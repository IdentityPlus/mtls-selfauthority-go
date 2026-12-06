/*
 * Copyright (c) 2026 Identity Plus, Inc.
 * SPDX-License-Identifier: BSD-3-Clause-Clear
 *
 * Part of the Identity Plus selfauthority client library for Go. Use of this source code is
 * governed by the Clear BSD License, found in the LICENSE file at the root of this repository.
 * The license grants no patent rights.
 */

package main

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func Test_parse_yaml(t *testing.T) {
	values, err := parse_yaml(`
# a comment
verbose: true            # trailing comment
id_directory: "/var/ids"
device_name: 'it''s me'
identity_broker: mtlsid.org
trust_store:
    - "./a.cer"
    - ./b#c.cer
inline: [x, "y z"]
empty_list:
`)
	if err != nil {
		t.Fatal(err)
	}

	checks := map[string]string{"verbose": "true", "id_directory": "/var/ids", "device_name": "it's me", "identity_broker": "mtlsid.org"}
	for key, want := range checks {
		if values[key].scalar != want {
			t.Errorf("%s: want %q, got %q", key, want, values[key].scalar)
		}
	}
	if !reflect.DeepEqual(values["trust_store"].list, []string{"./a.cer", "./b#c.cer"}) {
		t.Errorf("trust_store: %q", values["trust_store"].list)
	}
	if !reflect.DeepEqual(values["inline"].list, []string{"x", "y z"}) {
		t.Errorf("inline: %q", values["inline"].list)
	}
	if len(values["empty_list"].list) != 0 {
		t.Errorf("empty_list: %q", values["empty_list"].list)
	}
}

func Test_parse_yaml_errors(t *testing.T) {
	for _, bad := range []string{"- orphan", "key \"value\"", "  indented: x", `key: "open`, "key: [a, b"} {
		if _, err := parse_yaml(bad); err == nil {
			t.Errorf("must fail: %q", bad)
		}
	}
}

func Test_old_sample_configuration(t *testing.T) {
	// the sample shipped with the old CLI, with its trust store typo
	dir := t.TempDir()
	path := filepath.Join(dir, "mtls-id.yaml")
	os.WriteFile(path, []byte("verbose: false\nid_directory: \".\"\ndevice_name: \"field-agent\"\nturst_store: \n    - \"./service-id/identity-plus-root-ca.cer\"\n"), 0o644)

	c, err := load_config(path)
	if err != nil {
		t.Fatal(err)
	}
	if c.Device_name != "field-agent" || c.Id_directory != dir || c.Verbose {
		t.Fatalf("config: %+v", c)
	}
	want := filepath.Join(dir, "service-id", "identity-plus-root-ca.cer")
	if len(c.Trust_store) != 1 || c.Trust_store[0] != want {
		t.Fatalf("the misspelled trust store must be read, relative to the file: %q", c.Trust_store)
	}

	// the trust chain does not exist yet: skipped, not an error
	if files := c.existing_trust_store(); len(files) != 0 {
		t.Fatalf("missing trust store files must be skipped: %q", files)
	}
}

func Test_generated_old_configuration(t *testing.T) {
	// what the old CLI wrote when no configuration existed
	values, err := parse_yaml("verbose: true\nid_directory: \".\"\ndevice_name: \"host\"\ntrust_store:\n    - \"./service-id/identity-plus-root-ca.cer\"")
	if err != nil || values["trust_store"].list[0] != "./service-id/identity-plus-root-ca.cer" {
		t.Fatalf("%v %v", values, err)
	}
}

func Test_no_configuration_file(t *testing.T) {
	wd, _ := os.Getwd()
	defer os.Chdir(wd)
	os.Chdir(t.TempDir())

	c, err := load_config("")
	if err != nil || c.Source != "" || c.Id_directory != "." {
		t.Fatalf("defaults without a file: %+v, %v", c, err)
	}
	if _, err := os.Stat(config_file); err == nil {
		t.Fatal("the configuration file must never be created")
	}

	if _, err := load_config("/does/not/exist.yaml"); err == nil {
		t.Fatal("an explicit file that does not exist must fail")
	}
}
