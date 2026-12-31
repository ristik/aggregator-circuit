package main

import (
	"os"
	"strings"
	"testing"
)

func TestResume(t *testing.T) {
	for _, data := range []string{"unrelated text", "unrelated\n", "{\"position\":0}\npartial", header[:len(header)-1]} {
		f, err := os.CreateTemp(t.TempDir(), "history")
		if err != nil {
			t.Fatal(err)
		}
		if _, err = f.WriteString(data); err != nil {
			t.Fatal(err)
		}
		if _, err = f.Seek(0, 0); err != nil {
			t.Fatal(err)
		}
		if _, _, err = resume(f); err == nil {
			t.Fatal("accepted foreign file")
		}
		if err = f.Close(); err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(f.Name())
		if err != nil || string(got) != data {
			t.Fatal("foreign file changed")
		}
	}
	f, err := os.CreateTemp(t.TempDir(), "history")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, _, err = resume(f); err != nil {
		t.Fatal(err)
	}
	const row = "{\"position\":0,\"index\":7}\n"
	if _, err = f.WriteString(row + "partial"); err != nil {
		t.Fatal(err)
	}
	if _, err = f.Seek(0, 0); err != nil {
		t.Fatal(err)
	}
	tip, last, err := resume(f)
	if err != nil || tip.Index != 7 || string(last) != row {
		t.Fatal("wrong resume point")
	}
	got, err := os.ReadFile(f.Name())
	if err != nil || string(got) != header+row {
		t.Fatal("wrong resumed content")
	}
}

func TestChangedRootNeedsLeaves(t *testing.T) {
	zero := strings.Repeat("0", 64)
	r := round{}
	if err := r.validate(); err != nil {
		t.Fatal(err)
	}
	r.Root = zero
	if err := r.validate(); err != nil {
		t.Fatal(err)
	}
	r.Root = strings.Repeat("1", 64)
	if err := r.validate(); err == nil {
		t.Fatal("accepted missing leaves")
	}
	r.Leaves = [][2]string{{"key", "value"}}
	if err := r.validate(); err != nil {
		t.Fatal(err)
	}
	r.Previous = r.Root
	r.Leaves = nil
	if err := r.validate(); err != nil {
		t.Fatal(err)
	}
}
