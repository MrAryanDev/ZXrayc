package zxrayc

import "testing"

func TestConfigValidation(t *testing.T) {
	cfg := []byte(`{"version":{"min":"25.8.3"},"log":{"loglevel":"warning"},"inbounds":[{"protocol":"socks","port":1080,"tag":"in"}],"outbounds":[{"protocol":"freedom","tag":"out"}]}`)
	var c Config
	if err := c.UnmarshalJSON(cfg); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestInvalidLogLevel(t *testing.T) {
	cfg := []byte(`{"log":{"loglevel":"verbose"}}`)
	var c Config
	if err := c.UnmarshalJSON(cfg); err == nil {
		t.Fatal("expected error")
	}
}
