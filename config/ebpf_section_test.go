package config

import (
	"reflect"
	"testing"

	IN "github.com/metacubex/mihomo/listener/inbound"
)

const topLevelEBPFConfig = `
ebpf:
  mode: hybrid
  network: [tcp, udp]
  udp-timeout: 300
  bypass-rule-set: [CN-IP]
  bypass-tun-direct: true
  fakeip-icmp: off
  local:
    enable: true
    data-plane: cgroup
    dns-mode: hijack
    ipv6: true
    bypass-private-address: true
    include-uid: [0, 1000]
    exclude-uid: [1052]
    bypass-port: [22]
  shared:
    enable: true
    interface: [br0]
    allow-default-upstream: false
    data-plane: packet_rewrite
    dns-mode: hijack
    ipv6: true
    bypass-private-address: false
    include-source-cidr: []
    exclude-source-cidr: []
    include-mac-address: []
    exclude-mac-address: []
    bypass-port: []
`

func TestTopLevelEBPFSectionBuildsListener(t *testing.T) {
	raw, err := UnmarshalRawConfig([]byte(topLevelEBPFConfig))
	if err != nil {
		t.Fatal(err)
	}
	listeners, err := parseListeners(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(listeners) != 1 {
		t.Fatalf("listeners = %d, want 1", len(listeners))
	}
	l, ok := listeners["ebpf"]
	if !ok {
		t.Fatalf("missing listener named ebpf: %v", listeners)
	}
	option, ok := l.Config().(*IN.EBPFOption)
	if !ok {
		t.Fatalf("config = %T, want *inbound.EBPFOption", l.Config())
	}
	if option.Mode != "hybrid" || option.UDPTimeout != 300 {
		t.Fatalf("mode=%q udp-timeout=%d", option.Mode, option.UDPTimeout)
	}
	if !reflect.DeepEqual(option.Network, []string{"tcp", "udp"}) {
		t.Fatalf("network = %v", option.Network)
	}
	if !reflect.DeepEqual(option.BypassRuleSet, []string{"CN-IP"}) {
		t.Fatalf("bypass-rule-set = %v", option.BypassRuleSet)
	}
	if option.Local.DataPlane != "cgroup" || option.Local.DNSMode != "hijack" {
		t.Fatalf("local = %+v", option.Local)
	}
	if !reflect.DeepEqual(option.Local.IncludeUID, []uint32{0, 1000}) ||
		!reflect.DeepEqual(option.Local.ExcludeUID, []uint32{1052}) ||
		!reflect.DeepEqual(option.Local.BypassPort, []uint16{22}) {
		t.Fatalf("local policy = %+v", option.Local)
	}
	if option.Local.Enable == nil || !*option.Local.Enable ||
		option.Shared.Enable == nil || !*option.Shared.Enable {
		t.Fatalf("enable flags: local=%v shared=%v", option.Local.Enable, option.Shared.Enable)
	}
	if option.Shared.DataPlane != "packet_rewrite" ||
		!reflect.DeepEqual(option.Shared.Interface, []string{"br0"}) {
		t.Fatalf("shared = %+v", option.Shared)
	}
	if option.Shared.BypassPrivateAddress == nil || *option.Shared.BypassPrivateAddress {
		t.Fatalf("shared.bypass-private-address = %v", option.Shared.BypassPrivateAddress)
	}
}

func TestTopLevelEBPFSectionRejectsLegacyListener(t *testing.T) {
	raw, err := UnmarshalRawConfig([]byte(`
ebpf:
  mode: local
listeners:
  - name: ebpf-in
    type: ebpf
    mode: local
`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parseListeners(raw); err == nil {
		t.Fatal("mixing the top-level ebpf section with a type: ebpf listener was accepted")
	}
}

func TestTopLevelEBPFSectionCanBeDisabled(t *testing.T) {
	raw, err := UnmarshalRawConfig([]byte(`
ebpf:
  enable: false
  mode: hybrid
  shared:
    interface: [br0]
`))
	if err != nil {
		t.Fatal(err)
	}
	listeners, err := parseListeners(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(listeners) != 0 {
		t.Fatalf("disabled section still produced listeners: %v", listeners)
	}
}

func TestTopLevelEBPFSectionExplicitlyEnabled(t *testing.T) {
	raw, err := UnmarshalRawConfig([]byte(`
ebpf:
  enable: true
  mode: local
`))
	if err != nil {
		t.Fatal(err)
	}
	listeners, err := parseListeners(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(listeners) != 1 {
		t.Fatalf("enabled section produced %d listeners, want 1", len(listeners))
	}
	if _, ok := listeners["ebpf"]; !ok {
		t.Fatalf("missing listener named ebpf: %v", listeners)
	}
}

func TestTopLevelEBPFSectionEnableStringFalse(t *testing.T) {
	raw, err := UnmarshalRawConfig([]byte(`
ebpf:
  enable: "false"
  mode: local
`))
	if err != nil {
		t.Fatal(err)
	}
	listeners, err := parseListeners(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(listeners) != 0 {
		t.Fatalf("string enable: false still produced listeners: %v", listeners)
	}
}

func TestTopLevelEBPFSectionHonoursCustomName(t *testing.T) {
	raw, err := UnmarshalRawConfig([]byte(`
ebpf:
  name: ebpf-wan
  mode: local
`))
	if err != nil {
		t.Fatal(err)
	}
	listeners, err := parseListeners(raw)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := listeners["ebpf-wan"]; !ok {
		t.Fatalf("custom name was not used: %v", listeners)
	}
}
