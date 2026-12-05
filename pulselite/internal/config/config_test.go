package config

import (
	"strings"
	"testing"
)

func TestDefaultModeIsRPC(t *testing.T) {
	cfg, err := Parse(nil)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Mode != ModeRPC || cfg.Mode.Executes() {
		t.Fatalf("default mode %q, want rpc without execution", cfg.Mode)
	}
}

func TestFixedPeerProfileRestrictsListenersAndSources(t *testing.T) {
	t.Setenv("PULSELITE_UPSTREAM", "")
	t.Setenv("PULSELITE_P2P_BOOTNODES", "")
	args := []string{
		"--mode=rpc", "--p2p.fixed-peers=peers.txt", "--datadir=/private/run", "--authrpc.jwtsecret=/private/jwt",
		"--beacon=http://127.0.0.1:3500", "--rpc.addr=0.0.0.0", "--metrics.addr=:6060",
	}
	cfg, err := Parse(args)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.P2PFixedPeers != "peers.txt" || cfg.RPCAddr != "127.0.0.1" || cfg.AuthAddr != "127.0.0.1" || cfg.RPCPort != 0 || cfg.AuthPort != 0 || cfg.MetricsAdr != "127.0.0.1:0" {
		t.Fatalf("fixed-peer profile addresses: %+v", cfg)
	}
	for _, override := range []string{"--upstream=http://127.0.0.1:8545", "--p2p.bootnodes=unexpected", "--beacon=http://consensus:3500"} {
		if _, err := Parse(append(args, override)); err == nil {
			t.Fatalf("fixed-peer profile accepted %q", override)
		}
	}
}

func TestSizeDefaultsFollowMode(t *testing.T) {
	rpc, err := Parse(nil)
	if err != nil {
		t.Fatal(err)
	}
	if rpc.CacheMaxBytes != 1<<30 || rpc.DiskLimit != 3<<30 || rpc.DiskTotalLimit != 8e9 {
		t.Fatalf("rpc sizes: cache=%d exec=%d total=%d", rpc.CacheMaxBytes, rpc.DiskLimit, rpc.DiskTotalLimit)
	}
	full, err := Parse([]string{"--mode", "full", "--experimental.validator"})
	if err != nil {
		t.Fatal(err)
	}
	if full.CacheMaxBytes != 4<<30 || full.DiskLimit != 10<<30 || full.DiskTotalLimit != 25e9 {
		t.Fatalf("full sizes: cache=%d exec=%d total=%d", full.CacheMaxBytes, full.DiskLimit, full.DiskTotalLimit)
	}
	t.Setenv("PULSELITE_CACHE_MAX_BYTES", "") // empty env (compose pass-through) = default
	over, err := Parse([]string{"--cache.max-bytes", "512MiB"})
	if err != nil {
		t.Fatal(err)
	}
	if over.CacheMaxBytes != 512<<20 {
		t.Fatalf("explicit cache size ignored: %d", over.CacheMaxBytes)
	}
}

func TestValidatingModesNeedExperimentalFlag(t *testing.T) {
	for _, mode := range []string{"validator", "full"} {
		if _, err := Parse([]string{"--mode", mode}); err == nil || !strings.Contains(err.Error(), "experimental") {
			t.Fatalf("mode %s without flag: err = %v, want experimental hint", mode, err)
		}
		cfg, err := Parse([]string{"--mode", mode, "--experimental.validator"})
		if err != nil {
			t.Fatalf("mode %s with flag: %v", mode, err)
		}
		if !cfg.Mode.Executes() {
			t.Fatalf("mode %s should execute blocks", mode)
		}
	}
}

// The beacon and upstream URLs are parsed at startup, as every request parses
// them, and a refused URL stops startup with the flag and the cause.
func TestEndpointURLsCheckedAtStartup(t *testing.T) {
	t.Setenv("PULSELITE_BEACON", "")
	t.Setenv("PULSELITE_UPSTREAM", "")
	refused := []struct {
		arg  string
		want []string
	}{
		{"--beacon=http://::1:5052", []string{"--beacon", `invalid port "::1:5052" after host`}},
		{"--beacon=http://::1/", []string{"--beacon", `invalid port "::1" after host`}},
		{"--upstream=http://::1:8545", []string{"--upstream", "URL 1 of 1", `invalid port "::1:8545" after host`}},
		{"--upstream=http://127.0.0.1:8545,http://::1/", []string{"--upstream", "URL 2 of 2", `invalid port "::1" after host`}},
	}
	for _, c := range refused {
		_, err := Parse([]string{c.arg})
		if err == nil {
			t.Fatalf("%s accepted", c.arg)
		}
		for _, w := range c.want {
			if !strings.Contains(err.Error(), w) {
				t.Errorf("%s: error %q lacks %q", c.arg, err, w)
			}
		}
	}

	// Userinfo, path and query never appear in the error.
	private := []struct {
		url, want string
		secrets   []string
	}{
		{"https://user:s3cret@rpc.example:80x/v1/abc?apikey=q", "invalid port after host", []string{"user", "s3cret", "80x", "v1", "abc", "apikey"}},
		{"https://rpc.example/v1/abc%zz?apikey=q", "invalid URL escape", []string{"v1", "abc", "zz", "apikey"}},
		// The "/" in the password ends the authority, so url.Parse reads
		// "user:pa" as host and port.
		{"https://user:pa/ss@rpc.example/v1", "invalid port after host", []string{"user", ":pa", "ss@", "v1"}},
	}
	for _, c := range private {
		_, err := Parse([]string{"--upstream=" + c.url})
		if err == nil {
			t.Fatalf("%s accepted", c.url)
		}
		if !strings.Contains(err.Error(), "--upstream") || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: error %q, want the flag and %q", c.url, err, c.want)
		}
		for _, s := range c.secrets {
			if strings.Contains(err.Error(), s) {
				t.Errorf("%s: error %q shows %q", c.url, err, s)
			}
		}
	}

	for _, beacon := range []string{"http://[::1]:5052", "http://127.0.0.1:5052", "http://consensus:3500", "https://beacon.example/"} {
		if _, err := Parse([]string{"--beacon=" + beacon}); err != nil {
			t.Errorf("beacon %s refused: %v", beacon, err)
		}
	}
	upstreams := "http://[::1]:8545,http://127.0.0.1:8545,https://user:pw@rpc.example/v1/key,ws://localhost:8546,wss://rpc.example/ws"
	cfg, err := Parse([]string{"--upstream=" + upstreams})
	if err != nil {
		t.Fatalf("upstreams refused: %v", err)
	}
	if len(cfg.Upstreams) != 5 {
		t.Fatalf("upstreams %q", cfg.Upstreams)
	}
}

// Every mode polls the beacon node, so in every mode its URL must be http or
// https with a host and a port TCP can dial. Each upstream must use a scheme
// rpc.DialOptions dials, and its TCP transports need the same host and port.
func TestEndpointSchemeHostAndPortCheckedAtStartup(t *testing.T) {
	t.Setenv("PULSELITE_BEACON", "")
	t.Setenv("PULSELITE_UPSTREAM", "")
	t.Setenv("PULSELITE_P2P_BOOTNODES", "")
	modes := []struct {
		name         string
		args         []string
		acceptBeacon string
	}{
		{"rpc", []string{"--mode=rpc"}, "http://consensus:3500"},
		{"validator", []string{"--mode=validator", "--experimental.validator"}, "http://consensus:3500"},
		{"full", []string{"--mode=full", "--experimental.validator"}, "http://consensus:3500"},
		{"fixed-peers", []string{"--mode=rpc", "--p2p.fixed-peers=peers.txt", "--datadir=/private/run", "--authrpc.jwtsecret=/private/jwt"}, "http://127.0.0.1:3500"},
	}
	beacons := []struct{ value, want string }{
		{"consensus:3500", "scheme must be http or https"}, // url.Parse reads "consensus" as the scheme
		{"", "empty URL"},
		{"/", "empty URL"}, // the trailing "/" is trimmed
		{"ws://consensus:3500", "scheme must be http or https"},
		{"http:///eth", "missing host"},
		{"http:consensus:3500", "missing host"},
		{"http://127.0.0.1:99999", "port must be 1 to 65535"},
		{"http://127.0.0.1:65536", "port must be 1 to 65535"},
		{"http://127.0.0.1:0", "port must be 1 to 65535"},
	}
	for _, m := range modes {
		args := func(extra ...string) []string { return append(append([]string{}, m.args...), extra...) }
		for _, b := range beacons {
			_, err := Parse(args("--beacon=" + b.value))
			if want := "--beacon (PULSELITE_BEACON) is not a valid URL: " + b.want; err == nil || err.Error() != want {
				t.Errorf("%s mode, --beacon=%q: error %v, want %q", m.name, b.value, err, want)
			}
		}
		for _, beacon := range []string{m.acceptBeacon, "http://127.0.0.1:65535"} {
			if _, err := Parse(args("--beacon=" + beacon)); err != nil {
				t.Errorf("%s mode: beacon %s refused: %v", m.name, beacon, err)
			}
		}
	}
	// url.Parse lowers the scheme, and an empty port means the scheme's default.
	for _, beacon := range []string{"HTTPS://beacon.example", "http://consensus:"} {
		if _, err := Parse([]string{"--beacon=" + beacon}); err != nil {
			t.Errorf("beacon %s refused: %v", beacon, err)
		}
	}

	upstreams := []struct{ value, want string }{
		{"localhost:8545", "URL 1 of 1 is not a valid URL: scheme must be"}, // the scheme is "localhost"
		{"unix:///run/pulse.ipc", "URL 1 of 1 is not a valid URL: scheme must be"},
		{"http://127.0.0.1:8545,ftp://rpc.example", "URL 2 of 2 is not a valid URL: scheme must be"},
		{"http:///rpc", "URL 1 of 1 is not a valid URL: missing host"},
		{"wss:///ws", "URL 1 of 1 is not a valid URL: missing host"},
		{"http://127.0.0.1:99999", "URL 1 of 1 is not a valid URL: port must be 1 to 65535"},
		{"https://rpc.example:65536/v1", "URL 1 of 1 is not a valid URL: port must be 1 to 65535"},
		{"http://127.0.0.1:8545,ws://localhost:0", "URL 2 of 2 is not a valid URL: port must be 1 to 65535"},
	}
	for _, u := range upstreams {
		_, err := Parse([]string{"--upstream=" + u.value})
		if err == nil || !strings.Contains(err.Error(), "--upstream (PULSELITE_UPSTREAM) "+u.want) {
			t.Errorf("--upstream=%s: error %v, want %q", u.value, err, u.want)
		}
	}

	// Without "//", url.Parse reads the user name as the scheme, so the scheme is
	// never shown.
	for _, flag := range []string{"--beacon", "--upstream"} {
		_, err := Parse([]string{flag + "=alice:s3cret@rpc.example:8545"})
		if err == nil || !strings.Contains(err.Error(), "scheme must be") {
			t.Fatalf("%s: error %v, want a scheme error", flag, err)
		}
		for _, s := range []string{"alice", "s3cret", "rpc.example"} {
			if strings.Contains(err.Error(), s) {
				t.Errorf("%s: error %q shows %q", flag, err, s)
			}
		}
		// The "/" in the password ends the authority, so url.Parse reads
		// "user:99999" as host and port; the port is never shown either.
		_, err = Parse([]string{flag + "=https://user:99999/x@rpc.example"})
		if err == nil || !strings.Contains(err.Error(), "port must be") {
			t.Fatalf("%s: error %v, want a port error", flag, err)
		}
		for _, s := range []string{"user", "99999", "rpc.example"} {
			if strings.Contains(err.Error(), s) {
				t.Errorf("%s: error %q shows %q", flag, err, s)
			}
		}
	}

	// IPC paths (no scheme) and stdio are dialled too. An empty list keeps its
	// meaning: no upstreams, so the service uses the p2p network.
	cfg, err := Parse([]string{"--upstream=/run/pulse/geth.ipc,geth.ipc,stdio://,HTTP://127.0.0.1:8545,http://127.0.0.1:65535,wss://rpc.example:65535/ws"})
	if err != nil {
		t.Fatalf("upstreams refused: %v", err)
	}
	if len(cfg.Upstreams) != 6 {
		t.Fatalf("upstreams %q", cfg.Upstreams)
	}
	for _, empty := range []string{"--upstream=", "--upstream=,"} {
		cfg, err := Parse([]string{empty})
		if err != nil {
			t.Errorf("%s refused: %v", empty, err)
		} else if len(cfg.Upstreams) != 0 {
			t.Errorf("%s: upstreams %q", empty, cfg.Upstreams)
		}
	}
}
