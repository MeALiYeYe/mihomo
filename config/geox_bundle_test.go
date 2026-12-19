package config

import (
	"strings"
	"testing"
)

func TestDefaultGeoxURLBundle(t *testing.T) {
	raw, err := UnmarshalRawConfig([]byte("port: 7890\n"))
	if err != nil {
		t.Fatal(err)
	}
	if raw.GeoXUrl.Bundle == "" {
		t.Fatal("default geox-url.bundle is empty")
	}
	if !strings.HasSuffix(raw.GeoXUrl.Bundle, "BundleMRS.7z") {
		t.Fatalf("default geox-url.bundle = %q, want BundleMRS.7z URL", raw.GeoXUrl.Bundle)
	}
}

func TestCustomGeoxURLBundle(t *testing.T) {
	const want = "https://example.com/mirror/BundleMRS.7z"
	raw, err := UnmarshalRawConfig([]byte("geox-url:\n  bundle: \"" + want + "\"\n"))
	if err != nil {
		t.Fatal(err)
	}
	if raw.GeoXUrl.Bundle != want {
		t.Fatalf("geox-url.bundle = %q, want %q", raw.GeoXUrl.Bundle, want)
	}
}

func TestGeoxURLBundlePropagatesToConfig(t *testing.T) {
	const want = "https://example.com/custom/BundleMRS.7z"
	raw, err := UnmarshalRawConfig([]byte("geox-url:\n  bundle: \"" + want + "\"\n"))
	if err != nil {
		t.Fatal(err)
	}
	general, err := parseGeneral(raw)
	if err != nil {
		t.Fatal(err)
	}
	if general.GeoXUrl.Bundle != want {
		t.Fatalf("General.GeoXUrl.Bundle = %q, want %q", general.GeoXUrl.Bundle, want)
	}
}
