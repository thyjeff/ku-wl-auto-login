package main

import (
	"encoding/binary"
	"encoding/xml"
	"reflect"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
)

func TestParseHardwarePorts(t *testing.T) {
	sample := `
Hardware Port: USB 10/100/1000 LAN
Device: en5
Ethernet Address: 00:11:22:33:44:55

Hardware Port: Wi-Fi
Device: en0
Ethernet Address: a4:83:e7:12:34:56

Hardware Port: Thunderbolt Bridge
Device: bridge0
Ethernet Address: 82:15:39:00:00:00

Hardware Port: Wi-Fi 2
Device: en7
Ethernet Address: 11:22:33:44:55:66
`
	got := parseHardwarePorts(sample)
	want := []string{"en0", "en7"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("parseHardwarePorts = %v, want %v", got, want)
	}
	if len(parseHardwarePorts("Hardware Port: Ethernet\nDevice: en0\n")) != 0 {
		t.Fatal("matched non-Wi-Fi port")
	}
}

func TestParseIPConfigSummary(t *testing.T) {
	connected := `<dictionary> {
  BSSID : aa:bb:cc:dd:ee:ff
  InterfaceType : WiFi
  LinkStatusActive : TRUE
  SSID : KU-WL
}
`
	gotSSID, linkKnown, linkActive, redacted := parseIPConfigSummary(connected)
	if gotSSID != "KU-WL" || !linkKnown || !linkActive || redacted {
		t.Fatalf("unexpected parse: ssid=%q linkKnown=%v linkActive=%v redacted=%v", gotSSID, linkKnown, linkActive, redacted)
	}

	redactedSummary := `<dictionary> {
  LinkStatusActive : TRUE
  SSID : <redacted>
}
`
	gotSSID, linkKnown, linkActive, redacted = parseIPConfigSummary(redactedSummary)
	if gotSSID != "" || !linkKnown || !linkActive || !redacted {
		t.Fatalf("expected redacted: ssid=%q linkKnown=%v linkActive=%v redacted=%v", gotSSID, linkKnown, linkActive, redacted)
	}

	downSummary := `<dictionary> {
  LinkStatusActive : FALSE
}
`
	gotSSID, linkKnown, linkActive, redacted = parseIPConfigSummary(downSummary)
	if gotSSID != "" || !linkKnown || linkActive || redacted {
		t.Fatalf("expected inactive link: ssid=%q linkKnown=%v linkActive=%v redacted=%v", gotSSID, linkKnown, linkActive, redacted)
	}
}

func TestParseSystemProfilerAirPort(t *testing.T) {
	onTarget := []byte(`{
  "SPAirPortDataType": [{
    "spairport_airport_interfaces": [{
      "_name": "en0",
      "spairport_status_information": "spairport_status_connected",
      "spairport_current_network_information": {"_name": "KU-WL"}
    }]
  }]
}`)
	connected, definitive, redacted, err := parseSystemProfilerAirPort(onTarget, "KU-WL")
	if err != nil || connected != "en0" || !definitive || redacted {
		t.Fatalf("unexpected result: device=%q definitive=%v redacted=%v err=%v", connected, definitive, redacted, err)
	}

	onOther := []byte(`{
  "SPAirPortDataType": [{
    "spairport_airport_interfaces": [{
      "_name": "en0",
      "spairport_status_information": "spairport_status_connected",
      "spairport_current_network_information": {"_name": "CafeWiFi"}
    }]
  }]
}`)
	connected, definitive, redacted, err = parseSystemProfilerAirPort(onOther, "KU-WL")
	if err != nil || connected != "" || !definitive || redacted {
		t.Fatalf("unexpected other SSID result: device=%q definitive=%v redacted=%v err=%v", connected, definitive, redacted, err)
	}

	disconnected := []byte(`{
  "SPAirPortDataType": [{
    "spairport_airport_interfaces": [{
      "_name": "en0",
      "spairport_status_information": "spairport_status_not_connected"
    }]
  }]
}`)
	connected, definitive, redacted, err = parseSystemProfilerAirPort(disconnected, "KU-WL")
	if err != nil || connected != "" || !definitive || redacted {
		t.Fatalf("unexpected disconnected result: device=%q definitive=%v redacted=%v err=%v", connected, definitive, redacted, err)
	}

	redactedJSON := []byte(`{
  "SPAirPortDataType": [{
    "spairport_airport_interfaces": [{
      "_name": "en0",
      "spairport_status_information": "spairport_status_connected",
      "spairport_current_network_information": {"_name": "<redacted>"}
    }]
  }]
}`)
	connected, definitive, redacted, err = parseSystemProfilerAirPort(redactedJSON, "KU-WL")
	if err != nil || connected != "" || definitive || !redacted {
		t.Fatalf("expected redacted result: device=%q definitive=%v redacted=%v err=%v", connected, definitive, redacted, err)
	}
}

func TestRenderLaunchAgentPlist(t *testing.T) {
	bin := "/Users/a&b/.local/bin/kuwl"
	log := "/Users/a&b/Library/Logs/kuwl/watch.log"
	data, err := renderLaunchAgentPlist(bin, log)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	for _, want := range []string{
		managedPlistTag,
		launchdLabel,
		"/Users/a&amp;b/.local/bin/kuwl",
		"<string>--watch</string>",
		"<string>--non-interactive</string>",
		"/Users/a&amp;b/Library/Logs/kuwl/watch.log",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("plist missing %q:\n%s", want, text)
		}
	}
	for _, want := range []string{
		"<key>KeepAlive</key>",
		"<key>SuccessfulExit</key>",
		"<false/>",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("plist missing %q:\n%s", want, text)
		}
	}
	var doc any
	if err := xml.Unmarshal(data, &doc); err != nil {
		t.Fatalf("invalid XML plist: %v", err)
	}
}

func TestDarwinHelpers(t *testing.T) {
	if sameCredentialID("User", "user") {
		t.Fatal("expected case-sensitive credential ID comparison on macOS")
	}
	if !sameCredentialID("User", "User") {
		t.Fatal("expected equal IDs to match")
	}
	imported, err := importLegacy()
	if imported || err != nil {
		t.Fatalf("unexpected importLegacy result: %v, %v", imported, err)
	}
}

func TestParseInterfaceTraffic(t *testing.T) {
	var header unix.IfMsghdr2
	message := make([]byte, unix.SizeofIfMsghdr2)
	binary.NativeEndian.PutUint16(message, uint16(len(message)))
	message[3] = unix.RTM_IFINFO2
	binary.NativeEndian.PutUint16(message[unsafe.Offsetof(header.Index):], 5)
	binary.NativeEndian.PutUint64(message[unsafe.Offsetof(header.Data)+unsafe.Offsetof(header.Data.Ibytes):], 1<<35)
	binary.NativeEndian.PutUint64(message[unsafe.Offsetof(header.Data)+unsafe.Offsetof(header.Data.Obytes):], 1<<33)
	got, err := parseInterfaceTraffic(message, 5)
	if err != nil || got != (trafficBytes{1 << 35, 1 << 33}) {
		t.Fatalf("unexpected interface traffic %+v, error %v", got, err)
	}
	if _, err := parseInterfaceTraffic(message[:len(message)-1], 5); err == nil {
		t.Fatal("accepted a truncated routing message")
	}
}
