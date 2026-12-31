package kb

import (
	"testing"

	"github.com/NycolazSec/tcpcat/internal/ports"
)

func TestEmbeddedDictionaryIsValid(t *testing.T) {
	d, err := Parse(servicesYAML)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(d.All()); n < 80 {
		t.Fatalf("dictionary has %d services, expected the full set", n)
	}
}

func TestImmichEntry(t *testing.T) {
	s := Default().Get("immich")
	if s == nil {
		t.Fatal("immich missing from the dictionary")
	}
	if s.Exposure != Restricted || s.Risk == "" || len(s.Ports) != 1 || s.Ports[0] != 2283 {
		t.Fatalf("immich entry is wrong: %+v", s)
	}
}

func TestInheritance(t *testing.T) {
	d := Default()
	o := d.Get("openssh")
	if o == nil {
		t.Fatal("openssh missing")
	}
	if o.Exposure != Restricted || o.Why.FR == "" || o.Protocol() != "ssh" {
		t.Fatalf("openssh did not inherit from ssh: %+v", o)
	}
	if len(o.Ports) != 0 {
		t.Fatalf("ports must not be inherited, got %v", o.Ports)
	}
	m := d.Get("mysql")
	if m.Exposure != Private || m.Risk != "high" || m.Protocol() != "mysql" {
		t.Fatalf("mysql did not inherit from the database group: %+v", m)
	}
	if d.Get("database") != nil {
		t.Fatal("abstract entries must not be returned")
	}
	if tls := d.Get("mqtt-tls"); tls.IsInsecure() {
		t.Fatal("mqtt-tls overrides insecure: false")
	}
}

func TestLookups(t *testing.T) {
	d := Default()
	for name, want := range map[string]string{
		"openssh": "openssh", "ms-wbt-server": "rdp", "Microsoft-IIS": "iis",
		"microsoft-ds": "smb", "ssl/http": "https", "redis": "redis",
	} {
		if s := d.ByName(name); s == nil || s.ID != want {
			t.Errorf("ByName(%q) = %v, want %s", name, s, want)
		}
	}
	ids := func(ss []*Service) map[string]bool {
		m := map[string]bool{}
		for _, s := range ss {
			m[s.ID] = true
		}
		return m
	}
	if got := ids(d.ByPort(6379)); !got["redis"] {
		t.Errorf("port 6379: %v", got)
	}
	if got := ids(d.ByPort(2222)); !got["ethernet-ip"] {
		t.Errorf("port 2222: %v", got)
	}
	if got := ids(d.ByUDPPort(161)); !got["snmp"] {
		t.Errorf("udp 161: %v", got)
	}
}

func TestNginxProxyManagerAdminPort(t *testing.T) {
	d := Default()
	s := d.Get("nginx-proxy-manager")
	if s == nil {
		t.Fatal("nginx-proxy-manager missing")
	}
	if s.Exposure != Restricted {
		t.Fatalf("nginx-proxy-manager: exposure %v, want restricted", s.Exposure)
	}
	found := false
	for _, x := range d.ByPort(81) {
		found = found || x.ID == "nginx-proxy-manager"
	}
	if !found {
		t.Fatal("port 81 does not identify nginx-proxy-manager")
	}
}

func TestParseRejectsMistakes(t *testing.T) {
	for name, y := range map[string]string{
		"unknown field": "version: 1\nservices:\n  - id: x\n    nmae: X\n",
		"bad exposure":  "version: 1\nservices:\n  - id: x\n    name: X\n    exposure: open\n    risk: low\n    what: {en: a, fr: b}\n",
		"no why":        "version: 1\nservices:\n  - id: x\n    name: X\n    exposure: private\n    risk: low\n    what: {en: a, fr: b}\n",
		"parent loop":   "version: 1\nservices:\n  - id: a\n    parent: b\n  - id: b\n    parent: a\n",
	} {
		if _, err := Parse([]byte(y)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// Every port the dictionary can judge is scanned by --top-ports 200.
func TestDictionaryPortsAreInTheTopPorts(t *testing.T) {
	top := map[int]bool{}
	for _, p := range ports.GetTopPorts(200) {
		top[p] = true
	}
	for _, p := range Default().Ports() {
		if !top[p] {
			t.Errorf("port %d is in the dictionary but not in the first 200 top ports: add it to internal/ports dictionaryPorts", p)
		}
	}
}

// Uptime Kuma's dashboard listens on 3001 and must stay restricted: a later
// edit that drops or renames the entry should fail here, not in a scan.
func TestUptimeKumaIsLoaded(t *testing.T) {
	d := Default()
	s := d.Get("uptime-kuma")
	if s == nil {
		t.Fatal("uptime-kuma: missing from the dictionary")
	}
	if s.Exposure != Restricted {
		t.Errorf("uptime-kuma: exposure %q, want %q", s.Exposure, Restricted)
	}
	found := false
	for _, m := range d.ByPort(3001) {
		if m.ID == "uptime-kuma" {
			found = true
		}
	}
	if !found {
		t.Error("port 3001 does not lead to uptime-kuma")
	}
}

// The Rust entries are found by their ports and carry the exposure the
// dictionary promises: the game port is public, RCON is private.
func TestRustEntriesAreLoaded(t *testing.T) {
	d := Default()
	for id, want := range map[string]struct {
		exposure string
		udp      bool
		port     int
	}{
		"rust-game": {Public, true, 28015},
		"rust-rcon": {Private, false, 28016},
	} {
		s := d.Get(id)
		if s == nil {
			t.Errorf("%s: missing from the dictionary", id)
			continue
		}
		if s.Exposure != want.exposure {
			t.Errorf("%s: exposure %q, want %q", id, s.Exposure, want.exposure)
		}
		found := false
		var matches []*Service
		if want.udp {
			matches = d.ByUDPPort(want.port)
		} else {
			matches = d.ByPort(want.port)
		}
		for _, m := range matches {
			if m.ID == id {
				found = true
			}
		}
		if !found {
			t.Errorf("%s: port %d does not lead to it", id, want.port)
		}
	}
}

// Syncthing's sync port is public (devices must be approved), its web
// interface is private: the dictionary must keep both exposures.
func TestSyncthingIsLoaded(t *testing.T) {
	d := Default()
	for id, want := range map[string]struct {
		exposure string
		port     int
	}{
		"syncthing":     {Public, 22000},
		"syncthing-gui": {Private, 8384},
	} {
		s := d.Get(id)
		if s == nil {
			t.Errorf("%s: missing from the dictionary", id)
			continue
		}
		if s.Exposure != want.exposure {
			t.Errorf("%s: exposure %q, want %q", id, s.Exposure, want.exposure)
		}
		found := false
		for _, m := range d.ByPort(want.port) {
			if m.ID == id {
				found = true
			}
		}
		if !found {
			t.Errorf("port %d does not lead to %s", want.port, id)
		}
	}
}

// Plex Media Server's Remote Access forwards 32400 on purpose, so the entry
// must stay public and must be HTTP-aware, or a scan reports a generic web
// server instead of Plex.
func TestPlexIsLoaded(t *testing.T) {
	d := Default()
	s := d.Get("plex")
	if s == nil {
		t.Fatal("plex: missing from the dictionary")
	}
	if s.Exposure != Public {
		t.Errorf("plex: exposure %q, want %q", s.Exposure, Public)
	}
	if !s.SpeaksHTTP() {
		t.Error("plex: http is not set")
	}
	found := false
	for _, m := range d.ByPort(32400) {
		if m.ID == "plex" {
			found = true
		}
	}
	if !found {
		t.Error("port 32400 does not lead to plex")
	}
}

// Mumble listens on 64738 TCP and UDP and is meant to be public for players.
func TestMumbleIsLoaded(t *testing.T) {
	d := Default()
	s := d.Get("mumble")
	if s == nil {
		t.Fatal("mumble: missing from the dictionary")
	}
	if s.Exposure != Public {
		t.Errorf("mumble: exposure %q, want %q", s.Exposure, Public)
	}
	foundTCP := false
	for _, m := range d.ByPort(64738) {
		if m.ID == "mumble" {
			foundTCP = true
		}
	}
	if !foundTCP {
		t.Error("port 64738/tcp does not lead to mumble")
	}
	foundUDP := false
	for _, m := range d.ByUDPPort(64738) {
		if m.ID == "mumble" {
			foundUDP = true
		}
	}
	if !foundUDP {
		t.Error("port 64738/udp does not lead to mumble")
	}
}

// Netdata's dashboard on 19999 has no login by default; the entry must stay
// restricted and keep its port, so a scan explains it instead of "unknown".
func TestNetdataIsLoaded(t *testing.T) {
	d := Default()
	s := d.Get("netdata")
	if s == nil {
		t.Fatal("netdata: missing from the dictionary")
	}
	if s.Exposure != Restricted {
		t.Errorf("netdata: exposure %q, want %q", s.Exposure, Restricted)
	}
	found := false
	for _, m := range d.ByPort(19999) {
		if m.ID == "netdata" {
			found = true
		}
	}
	if !found {
		t.Error("port 19999/tcp does not lead to netdata")
	}
}

// n8n's editor and webhooks listen on 5678; its workflows hold credentials,
// so the entry must stay restricted and keep its port.
func TestN8nIsLoaded(t *testing.T) {
	d := Default()
	s := d.Get("n8n")
	if s == nil {
		t.Fatal("n8n: missing from the dictionary")
	}
	if s.Exposure != Restricted {
		t.Errorf("n8n: exposure %q, want %q", s.Exposure, Restricted)
	}
	found := false
	for _, m := range d.ByPort(5678) {
		if m.ID == "n8n" {
			found = true
		}
	}
	if !found {
		t.Error("port 5678/tcp does not lead to n8n")
	}
}

func TestMinecraftBedrockIsUDP(t *testing.T) {
	d := Default()
	for _, p := range []int{19132, 19133} {
		found := false
		for _, s := range d.ByUDPPort(p) {
			if s.ID == "minecraft-bedrock" {
				found = true
			}
		}
		if !found {
			t.Errorf("udp %d: minecraft-bedrock not listed", p)
		}
	}
}

func TestFiveMAndTxAdminAreLoaded(t *testing.T) {
	d := Default()
	leads := func(entries []*Service, id string) bool {
		for _, m := range entries {
			if m.ID == id {
				return true
			}
		}
		return false
	}
	f := d.Get("fivem")
	if f == nil {
		t.Fatal("fivem: missing from the dictionary")
	}
	if f.Exposure != Public {
		t.Errorf("fivem: exposure %q, want %q", f.Exposure, Public)
	}
	if !leads(d.ByPort(30120), "fivem") {
		t.Error("port 30120/tcp does not lead to fivem")
	}
	if !leads(d.ByUDPPort(30120), "fivem") {
		t.Error("port 30120/udp does not lead to fivem")
	}
	x := d.Get("txadmin")
	if x == nil {
		t.Fatal("txadmin: missing from the dictionary")
	}
	if x.Exposure != Restricted {
		t.Errorf("txadmin: exposure %q, want %q", x.Exposure, Restricted)
	}
	if !leads(d.ByPort(40120), "txadmin") {
		t.Error("port 40120 does not lead to txadmin")
	}
}

func TestValheimIsLoaded(t *testing.T) {
	d := Default()
	s := d.Get("valheim")
	if s == nil {
		t.Fatal("valheim: missing from the dictionary")
	}
	if s.Exposure != Public {
		t.Errorf("valheim: exposure %q, want %q", s.Exposure, Public)
	}
	for _, port := range []int{2456, 2457} {
		found := false
		for _, m := range d.ByUDPPort(port) {
			if m.ID == "valheim" {
				found = true
			}
		}
		if !found {
			t.Errorf("udp %d does not lead to valheim", port)
		}
	}
}

// RustDesk's ID and relay servers listen on 21116 and 21117 (21116 also on
// UDP). They are restricted: clients must reach them, but anyone who does can
// use the relay, so the entry must keep its ports and its hint.
func TestRustDeskIsLoaded(t *testing.T) {
	d := Default()
	s := d.Get("rustdesk")
	if s == nil {
		t.Fatal("rustdesk: missing from the dictionary")
	}
	if s.Exposure != Restricted {
		t.Errorf("rustdesk: exposure %q, want %q", s.Exposure, Restricted)
	}
	if s.Risk != "medium" {
		t.Errorf("rustdesk: risk %q, want %q", s.Risk, "medium")
	}
	if s.Hint.EN == "" || s.Hint.FR == "" {
		t.Error("rustdesk: hint is missing in English or French")
	}
	leads := func(entries []*Service) bool {
		for _, m := range entries {
			if m.ID == "rustdesk" {
				return true
			}
		}
		return false
	}
	for _, p := range []int{21116, 21117} {
		if !leads(d.ByPort(p)) {
			t.Errorf("port %d/tcp does not lead to rustdesk", p)
		}
	}
	if !leads(d.ByUDPPort(21116)) {
		t.Error("port 21116/udp does not lead to rustdesk")
	}
}

// Ray's dashboard and Jobs API listen on 8265; they run code for anyone who
// reaches them, so the entry must stay private and critical.
func TestRayIsLoaded(t *testing.T) {
	d := Default()
	s := d.Get("ray")
	if s == nil {
		t.Fatal("ray: missing from the dictionary")
	}
	if s.Exposure != Private {
		t.Errorf("ray: exposure %q, want %q", s.Exposure, Private)
	}
	if s.Risk != "critical" {
		t.Errorf("ray: risk %q, want %q", s.Risk, "critical")
	}
	found := false
	for _, m := range d.ByPort(8265) {
		if m.ID == "ray" {
			found = true
		}
	}
	if !found {
		t.Error("port 8265 does not lead to ray")
	}
}

// Zabbix's agent (10050) and server (10051) must stay in the dictionary as
// private, medium-risk services: an agent describes its machine in detail, so
// a later edit that drops the entry or opens it up should fail here.
func TestZabbixIsLoaded(t *testing.T) {
	d := Default()
	s := d.Get("zabbix")
	if s == nil {
		t.Fatal("zabbix: missing from the dictionary")
	}
	if s.Exposure != Private {
		t.Errorf("zabbix: exposure %q, want %q", s.Exposure, Private)
	}
	if s.Risk != "medium" {
		t.Errorf("zabbix: risk %q, want %q", s.Risk, "medium")
	}
	for _, p := range []int{10050, 10051} {
		found := false
		for _, m := range d.ByPort(p) {
			if m.ID == "zabbix" {
				found = true
			}
		}
		if !found {
			t.Errorf("port %d does not lead to zabbix", p)
		}
	}
}
