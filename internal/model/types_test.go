package model

import "testing"

func TestParseEcosystem(t *testing.T) {
	tests := []struct {
		in      string
		want    Ecosystem
		wantErr bool
	}{
		{"go", EcosystemGo, false},
		{"Golang", EcosystemGo, false},
		{"python", EcosystemPython, false},
		{"PyPI", EcosystemPython, false},
		{"pip", EcosystemPython, false},
		{"py", EcosystemPython, false},
		{"java", EcosystemJava, false},
		{"MAVEN", EcosystemJava, false},
		{"gradle", EcosystemJava, false},
		{"javascript", EcosystemJavaScript, false},
		{"js", EcosystemJavaScript, false},
		{"TypeScript", EcosystemJavaScript, false},
		{"ts", EcosystemJavaScript, false},
		{"node", EcosystemJavaScript, false},
		{"nodejs", EcosystemJavaScript, false},
		{"npm", EcosystemJavaScript, false},
		{"rust", EcosystemRust, false},
		{"rs", EcosystemRust, false},
		{"cargo", EcosystemRust, false},
		{"crates", EcosystemRust, false},
		{"crates.io", EcosystemRust, false},
		{"cobol", "", true},
		{"", "", true},
	}

	for _, tc := range tests {
		got, err := ParseEcosystem(tc.in)
		if (err != nil) != tc.wantErr {
			t.Errorf("ParseEcosystem(%q) err=%v, wantErr=%v", tc.in, err, tc.wantErr)
			continue
		}
		if got != tc.want {
			t.Errorf("ParseEcosystem(%q)=%q, want %q", tc.in, got, tc.want)
		}
	}

	if EcosystemRust.OSVName() != "crates.io" || EcosystemRust.GHSAName() != "rust" || EcosystemRust.DepsDevName() != "cargo" {
		t.Errorf("unexpected rust ecosystem names: osv=%q ghsa=%q depsdev=%q", EcosystemRust.OSVName(), EcosystemRust.GHSAName(), EcosystemRust.DepsDevName())
	}
}

func TestNormalizePackageName(t *testing.T) {
	got, err := NormalizePackageName(EcosystemPython, " My_Pkg.Name__Test ")
	if err != nil || got != "my-pkg-name-test" {
		t.Fatalf("python normalize got (%q, %v), want my-pkg-name-test", got, err)
	}

	got, err = NormalizePackageName(EcosystemJava, "org.apache.logging.log4j:log4j-core")
	if err != nil || got != "org.apache.logging.log4j:log4j-core" {
		t.Fatalf("java normalize got (%q, %v)", got, err)
	}

	if _, err := NormalizePackageName(EcosystemJava, "log4j-core"); err == nil {
		t.Fatalf("expected error for java package without colon")
	}

	if _, err := NormalizePackageName(EcosystemJava, ":artifact"); err == nil {
		t.Fatalf("expected error for java package with empty groupId")
	}

	if _, err := NormalizePackageName(EcosystemGo, "  "); err == nil {
		t.Fatalf("expected error for blank package name")
	}
}

func TestGoVersionHelpers(t *testing.T) {
	osvCases := map[string]string{
		"v1.20.2":  "1.20.2",
		"1.20.2":   "1.20.2",
		"go1.21.0": "1.21.0",
		" v0.1.0 ": "0.1.0",
	}
	for in, want := range osvCases {
		if got := GoVersionForOSV(in); got != want {
			t.Errorf("GoVersionForOSV(%q)=%q, want %q", in, got, want)
		}
	}

	semverCases := map[string]string{
		"1.20.2":   "v1.20.2",
		"v1.20.2":  "v1.20.2",
		"go1.21.0": "v1.21.0",
		"":         "",
	}
	for in, want := range semverCases {
		if got := GoVersionForSemver(in); got != want {
			t.Errorf("GoVersionForSemver(%q)=%q, want %q", in, got, want)
		}
	}

	depsCases := map[string]string{
		"1.20.2":   "v1.20.2",
		"v1.20.2":  "v1.20.2",
		"go1.21.0": "go1.21.0",
	}
	for in, want := range depsCases {
		if got := GoVersionForDepsDev(in); got != want {
			t.Errorf("GoVersionForDepsDev(%q)=%q, want %q", in, got, want)
		}
	}
}

func TestSeverityHelpers(t *testing.T) {
	if got := NormalizeSeverity("moderate"); got != SeverityMedium {
		t.Errorf("NormalizeSeverity(moderate)=%q, want MEDIUM", got)
	}
	if got := SeverityFromCVSS(9.8); got != SeverityCritical {
		t.Errorf("SeverityFromCVSS(9.8)=%q", got)
	}
	if got := SeverityFromCVSS(7.0); got != SeverityHigh {
		t.Errorf("SeverityFromCVSS(7.0)=%q", got)
	}
	if got := SeverityFromCVSS(4.5); got != SeverityMedium {
		t.Errorf("SeverityFromCVSS(4.5)=%q", got)
	}
	if got := SeverityFromCVSS(2.0); got != SeverityLow {
		t.Errorf("SeverityFromCVSS(2.0)=%q", got)
	}
	if got := SeverityFromCVSS(0.0); got != SeverityUnknown {
		t.Errorf("SeverityFromCVSS(0.0)=%q", got)
	}
	if !(SeverityCritical.Rank() > SeverityHigh.Rank() && SeverityHigh.Rank() > SeverityMedium.Rank()) {
		t.Errorf("unexpected severity rank ordering")
	}
}
