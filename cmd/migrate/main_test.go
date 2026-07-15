package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDiscoverMigrationsPairsAndSortsFiles(t *testing.T) {
	directory := t.TempDir()
	for _, name := range []string{"0002_add_sessions.up.sql", "0001_init.down.sql", "0001_init.up.sql", "0002_add_sessions.down.sql", "README.md"} {
		if err := os.WriteFile(filepath.Join(directory, name), []byte("SELECT 1;"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	migrations, err := discoverMigrations(directory)
	if err != nil {
		t.Fatal(err)
	}
	if len(migrations) != 2 || migrations[0].version != 1 || migrations[1].version != 2 {
		t.Fatalf("unexpected migrations: %+v", migrations)
	}
	if migrations[0].downPath == "" || migrations[1].upPath == "" {
		t.Fatal("up/down files were not paired")
	}
}
