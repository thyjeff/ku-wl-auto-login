package main

import (
	"strings"
	"testing"
)

func TestUserServiceEnableTakesOverLegacyTasks(t *testing.T) {
	script := userServiceScript(true)
	for _, want := range []string{
		"KU-WL-AutoLogin",
		"KU-WL-AutoLogin-WiFiEvent",
		"Disable-ScheduledTask -InputObject $task",
		"Unregister-ScheduledTask -InputObject $task",
		"Register-ScheduledTask -TaskName $name",
		"$trigger.Repetition.Interval = 'PT5M'",
		"-RestartCount 999",
		"-RestartInterval",
		"Write-Output 'KU-WL background login enabled.'",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("enable script is missing %q", want)
		}
	}
	if strings.Contains(script, "Uninstall or disable the old KU-WL PowerShell scheduled tasks") {
		t.Error("enable script still refuses to run when legacy tasks are present")
	}
}

func TestUserServiceEnableVerifiesLegacyTaskOwner(t *testing.T) {
	script := userServiceScript(true)
	for _, want := range []string{
		"belongs to another Windows user",
		"Could not verify ownership of legacy task",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("enable script is missing ownership check %q", want)
		}
	}
}

func TestUserServiceDisableRemovesOnlyKuwlTask(t *testing.T) {
	script := userServiceScript(false)
	if !strings.Contains(script, "Unregister-ScheduledTask -InputObject $existing") {
		t.Error("disable script should remove the KUWL scheduled task")
	}
	if strings.Contains(script, "Register-ScheduledTask") ||
		strings.Contains(script, "KU-WL-AutoLogin") {
		t.Error("disable script should not register a task or touch legacy tasks")
	}
}
