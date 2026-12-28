package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestClientTool(t *testing.T) {
	const exe = "vibecollector-manage"
	db := filepath.Join(t.TempDir(), "t.db")
	var out, errb bytes.Buffer
	if code := execute(exe, []string{"add", "-db", db, "-id", "alpha", "-secret", "s3cret"}, &out, &errb); code != 0 {
		t.Fatal(code, errb.String())
	}
	if out.String() != "[created] clientId: alpha\n" {
		t.Fatal(out.String())
	}
	if strings.Contains(out.String()+errb.String(), "s3cret") {
		t.Fatal("secret printed")
	}
	out.Reset()
	if code := execute(exe, []string{"add", "-db", db, "-id", "beta", "-secret", "other"}, &out, &errb); code != 0 {
		t.Fatal(code, errb.String())
	}
	out.Reset()
	if code := execute(exe, []string{"add", "-db", db, "-id", "alpha", "-secret", "rotated"}, &out, &errb); code != 0 {
		t.Fatal(code, errb.String())
	}
	if out.String() != "[updated] clientId: alpha\n" {
		t.Fatal(out.String())
	}
	out.Reset()
	if code := execute(exe, []string{"list", "-db", db}, &out, &errb); code != 0 {
		t.Fatal(code, errb.String())
	}
	if out.String() != "alpha\nbeta\n" {
		t.Fatal(out.String())
	}
	if strings.Contains(out.String(), "rotated") || strings.Contains(out.String(), "other") {
		t.Fatal(out.String())
	}
	out.Reset()
	if code := execute(exe, []string{"remove", "-db", db, "-id", "beta"}, &out, &errb); code != 0 {
		t.Fatal(code, errb.String())
	}
	out.Reset()
	errb.Reset()
	if code := execute(exe, []string{"remove", "-db", db, "-id", "beta"}, &out, &errb); code != 1 {
		t.Fatal(code, errb.String())
	}
	if code := execute(exe, []string{"add", "-db", db, "-id", "bad id", "-secret", "x"}, &bytes.Buffer{}, &errb); code != 2 {
		t.Fatal(code)
	}
	if code := execute(exe, []string{"list", "-db", db, "-secret", "x"}, &bytes.Buffer{}, &errb); code != 2 {
		t.Fatal(code)
	}
}

func TestManageFlagValidationBeforeDBOpen(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "should-not-exist.db")
	cases := [][]string{
		{"add", "-db", dbPath, "-id", "a", "-gen-id", "-gen-secret"},
		{"add", "-db", dbPath, "-id", "a", "-secret", "s", "-gen-secret"},
		{"remove", "-db", dbPath, "-id", "a", "-gen-id"},
		{"list", "-db", dbPath, "-gen-secret"},
	}
	for _, args := range cases {
		var out, errb bytes.Buffer
		code := execute("vibecollector-manage", args, &out, &errb)
		if code != 2 {
			t.Fatalf("%v: want exit 2, got %d (out=%q err=%q)", args, code, out.String(), errb.String())
		}
		if out.Len() != 0 || errb.Len() == 0 {
			t.Fatalf("%v: expected error on stderr only (out=%q err=%q)", args, out.String(), errb.String())
		}
		if _, err := os.Stat(dbPath); !os.IsNotExist(err) {
			t.Fatalf("%v: DB file was created on invalid flags", args)
		}
	}
}
