package recog

import "testing"

func TestFingerprintsLoad(t *testing.T) {
	if Count() < 900 {
		t.Fatalf("only %d fingerprints: fingerprints.json is broken or truncated", Count())
	}
	if Source() == "" {
		t.Error("the fingerprints must say which Recog release they come from")
	}
}

func TestIdentify(t *testing.T) {
	cases := []struct {
		banner, family string
		want           Match
	}{
		{"SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3", "", Match{Protocol: "ssh", Product: "OpenSSH", Version: "9.2p1", OS: "Debian Linux 12.0"}},
		{"SSH-2.0-dropbear_2022.83", "ssh", Match{Protocol: "ssh", Product: "Dropbear SSH", Version: "2022.83"}},
		{"220 (vsFTPd 3.0.3)", "", Match{Protocol: "ftp", Product: "vsFTPd", Version: "3.0.3"}},
		{"220 mx.example.com ESMTP Exim 4.96 Mon, 01 Dec 2026 10:00:00 +0000", "smtp", Match{Protocol: "smtp", Product: "exim", Version: "4.96"}},
		{"+OK Dovecot (Ubuntu) ready.", "", Match{Protocol: "pop3", Product: "Dovecot", OS: "Ubuntu Linux"}},
		{"nginx/1.24.0", "http", Match{Protocol: "http", Product: "nginx", Version: "1.24.0"}},
		{"8.0.36-0ubuntu0.22.04.1", "mysql", Match{Protocol: "mysql", Product: "MySQL", Version: "8.0.36", OS: "Ubuntu Linux 22.04"}},
	}
	for _, c := range cases {
		got, ok := Identify(c.banner, c.family)
		if !ok || got.Protocol != c.want.Protocol || got.Product != c.want.Product || got.Version != c.want.Version || got.OS != c.want.OS {
			t.Errorf("Identify(%q, %q) = %+v, %v; want %+v", c.banner, c.family, got, ok, c.want)
		}
	}
}

func TestSoftwareName(t *testing.T) {
	for _, c := range []struct {
		m    Match
		want string
	}{
		{Match{Vendor: "OpenBSD", Product: "OpenSSH", Version: "8.9p1"}, "OpenSSH 8.9p1"},
		{Match{Vendor: "Apache", Product: "HTTPD", Version: "2.4.58"}, "Apache HTTPD 2.4.58"},
		{Match{Vendor: "nginx", Product: "nginx", Version: "1.24.0"}, "nginx 1.24.0"},
		{Match{Vendor: "Postfix", Product: "Postfix"}, "Postfix"},
	} {
		if got := c.m.Software(); got != c.want {
			t.Errorf("%+v: %q, want %q", c.m, got, c.want)
		}
	}
}

// A banner without its protocol's greeting is only read with the family's
// own fingerprints: a Server header is not checked against MySQL patterns,
// and nothing is read when the family is unknown.
func TestNoGreetingNeedsTheFamily(t *testing.T) {
	if m, ok := Identify("nginx/1.24.0", ""); ok {
		t.Errorf("read a Server header with no family: %+v", m)
	}
	if m, ok := Identify("nginx/1.24.0", "mysql"); ok {
		t.Errorf("read a Server header as MySQL: %+v", m)
	}
	if m, ok := Identify("220 (vsFTPd 3.0.3)", "smtp"); ok {
		t.Errorf("read an FTP greeting as SMTP: %+v", m)
	}
}
