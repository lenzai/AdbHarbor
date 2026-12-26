package harbor

import "testing"

func TestClassifyPIDSkipsEphemeralAdbClient(t *testing.T) {
	cfg := DefaultConfig()
	psInfoHook = func(pid int) (string, int, bool) {
		switch pid {
		case 500:
			return "adb", 400, true
		case 400:
			return "java", 1, true
		default:
			return "", 0, false
		}
	}
	defer func() { psInfoHook = nil }()

	session, observer := classifyPID(500, cfg)
	if observer {
		t.Fatal("expected non-observer")
	}
	if session != "java-400" {
		t.Fatalf("session=%q want java-400", session)
	}
}

func TestClassifyPIDDifferentParentsDoNotShareSession(t *testing.T) {
	cfg := DefaultConfig()
	psInfoHook = func(pid int) (string, int, bool) {
		switch pid {
		case 501:
			return "adb", 410, true
		case 502:
			return "adb", 420, true
		case 410:
			return "gradle", 1, true
		case 420:
			return "maestro", 1, true
		default:
			return "", 0, false
		}
	}
	defer func() { psInfoHook = nil }()

	s1, _ := classifyPID(501, cfg)
	s2, _ := classifyPID(502, cfg)
	if s1 == s2 {
		t.Fatalf("sessions should differ: both %q", s1)
	}
	if s1 != "gradle-410" || s2 != "maestro-420" {
		t.Fatalf("got %q and %q", s1, s2)
	}
}

func TestClassifyPIDOnlyLaunchdAncestorIsUnique(t *testing.T) {
	cfg := DefaultConfig()
	psInfoHook = func(pid int) (string, int, bool) {
		switch pid {
		case 600:
			return "adb", 1, true
		case 1:
			return "launchd", 0, true
		default:
			return "", 0, false
		}
	}
	defer func() { psInfoHook = nil }()

	s1, _ := classifyPID(600, cfg)
	s2, _ := classifyPID(601, cfg)
	if s1 != "pid-600" {
		t.Fatalf("session=%q want pid-600", s1)
	}
	psInfoHook = func(pid int) (string, int, bool) {
		switch pid {
		case 601:
			return "adb", 1, true
		case 1:
			return "launchd", 0, true
		default:
			return "", 0, false
		}
	}
	s2, _ = classifyPID(601, cfg)
	if s2 != "pid-601" {
		t.Fatalf("session=%q want pid-601", s2)
	}
	if s1 == s2 {
		t.Fatal("unrelated adb clients should not share launchd session")
	}
}

func TestClassifyPIDNearestAgentWins(t *testing.T) {
	cfg := DefaultConfig()
	psInfoHook = func(pid int) (string, int, bool) {
		switch pid {
		case 700:
			return "adb", 710, true
		case 710:
			return "sh", 720, true
		case 720:
			return "node", 1, true
		default:
			return "", 0, false
		}
	}
	defer func() { psInfoHook = nil }()

	session, _ := classifyPID(700, cfg)
	if session != "node-720" {
		t.Fatalf("session=%q want node-720", session)
	}
}

// A launchd script running "timeout 20 adb ..." twice is one session, and two
// scripts it starts are two more.
func TestClassifyPIDLaunchdScripts(t *testing.T) {
	cfg := DefaultConfig()
	tree := map[int]struct {
		name string
		ppid int
		args string
	}{
		1:   {"launchd", 0, "/sbin/launchd"},
		820: {"bash", 1, "bash nightly.sh"},
		801: {"adb", 811, ""}, 811: {"timeout", 820, ""},
		802: {"adb", 812, ""}, 812: {"timeout", 821, ""}, 821: {"bash", 820, "bash nightly.sh"}, // subshell
		804: {"adb", 840, ""}, 840: {"bash", 820, "bash a.sh A"},
		805: {"adb", 850, ""}, 850: {"bash", 820, "bash a.sh B"},
		803: {"adb", 813, ""}, 813: {"timeout", 830, ""}, 830: {"python3", 1, ""},
	}
	psInfoHook = func(pid int) (string, int, bool) {
		p, ok := tree[pid]
		return p.name, p.ppid, ok
	}
	psArgsHook = func(pid int) string { return tree[pid].args }
	defer func() { psInfoHook, psArgsHook = nil, nil }()

	for pid, want := range map[int]string{
		801: "bash-820", 802: "bash-820", 803: "python3-830", 804: "bash-840", 805: "bash-850",
	} {
		if got, _ := classifyPID(pid, cfg); got != want {
			t.Errorf("classifyPID(%d) = %q, want %q", pid, got, want)
		}
	}
}

func TestScriptOf(t *testing.T) {
	args := ""
	psArgsHook = func(pid int) string {
		if pid != 900 {
			t.Errorf("asked for pid %d", pid)
		}
		return args
	}
	cwd := "/w/my job"
	procCwdHook = func(int) string { return cwd }
	defer func() { psArgsHook, procCwdHook = nil, nil }()

	for _, c := range []struct{ session, args, want string }{
		{"python-900", "/x/bin/python /a/usage_collect.py --serial SECRET", "a/usage_collect.py"},
		{"python3.13-900", "python3.13 -I -X dev -Wignore run.py", "my-job/run.py"},
		{"python-900", "/F/Python.app/Contents/MacOS/Python /b/errai settings", "b/errai"},
		{"python-900", "python a(b).py", "my-job/a-b-.py"},
		{"python-900", "python src/run.py", "my-job/src/run.py"},
		{"python-900", "python /r/apps/family/scripts/run.py", "family/scripts/run.py"},
		{"python-900", "python /r/apps/Scripts/run.py", "apps/Scripts/run.py"},
		{"python-900", "python /scripts/run.py", "scripts/run.py"},
		{"python-900", "python ./run.py", "my-job/run.py"},
		{"python-900", "python ../run.py", "w/run.py"},
		{"python-900", "python /run.py", "run.py"},
		{"python-900", "python -c import(x) y.py", ""},
		{"python-900", "python -Ic code y.py", ""},
		{"python-900", "python -m pytest y.py", ""},
		{"python-900", "python - y.py", ""},
		{"python-900", "python", ""},
		{"python-900", "/My Apps/bin/python run.py", ""},
		{"python-900", "", ""},
		{"claude-900", "python run.py", ""},
		{"python", "python run.py", ""},
	} {
		args = c.args
		if got := scriptOf(c.session); got != c.want {
			t.Errorf("scriptOf(%q) with %q = %q, want %q", c.session, c.args, got, c.want)
		}
	}
	cwd, args = "", "python run.py"
	if got := scriptOf("python-900"); got != "run.py" {
		t.Errorf("without a folder: %q", got)
	}
	args = "python ../src/run.py"
	if got := scriptOf("python-900"); got != "src/run.py" {
		t.Errorf("without the folder above: %q", got)
	}
}
