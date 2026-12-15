package main

import (
	"testing"

	"github.com/zalando/go-keyring"
)

func TestVerifyLegacyAccounts(t *testing.T) {
	keyring.MockInit()
	defer keyring.MockRestore()
	primary, backup, err := parseLegacyAccounts("\ufeff# KU-WL\r\nSERAPH_ID=one\r\nPASSWORD=test=one\r\nBACKUP_SERAPH_ID=two\r\nBACKUP_PASSWORD=test-two\r\n")
	if err != nil {
		t.Fatal(err)
	}
	if err := keyring.Set(service, "one", "test=one"); err != nil {
		t.Fatal(err)
	}
	if err := keyring.Set(service, "two", "test-two"); err != nil {
		t.Fatal(err)
	}
	if err := verifyLegacyAccounts(config{Primary: "two", Backup: "one"}, primary, backup); err != nil {
		t.Fatal(err)
	}
	if err := verifyLegacyAccounts(config{Primary: "one"}, primary, backup); err == nil {
		t.Fatal("missing backup was accepted")
	}
	backup.password = "different"
	if err := verifyLegacyAccounts(config{Primary: "one", Backup: "two"}, primary, backup); err == nil {
		t.Fatal("different password was accepted")
	}
}
