package main

import (
	"bytes"
	"io"
	"strings"
	"testing"
)

func TestUsage(t *testing.T) {
	var stderr bytes.Buffer
	if execute([]string{"extra"}, io.Discard, &stderr) != 2 {
		t.Fatal(stderr.String())
	}
	if !strings.Contains(stderr.String(), "usage: vibecollector-ext-resource-fetch") {
		t.Fatal(stderr.String())
	}
	stderr.Reset()
	if execute([]string{"-cache", ""}, io.Discard, &stderr) != 2 {
		t.Fatal(stderr.String())
	}
}
