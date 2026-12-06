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
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// config_file is the configuration file read from the working directory when -c is not given.
const config_file = "mtls-id.yaml"

// config is what the CLI runs with: defaults, then the configuration file, then the flags.
type config struct {
	Source       string   // the configuration file read, "" if none
	Verbose      bool     // verbose
	Id_directory string   // id_directory: where the IDs are kept
	Device_name  string   // device_name: the agent name
	Broker       string   // identity_broker
	Trust_store  []string // trust_store (also read as turst_store, the typo of earlier sample files)
}

// default_config: the working directory, the host name, the default broker.
func default_config() *config {
	name, err := os.Hostname()
	if err != nil || name == "" {
		name = "field-agent"
	}
	return &config{Id_directory: ".", Device_name: name}
}

// load_config reads the configuration file at path over the defaults. With path "", it reads
// ./mtls-id.yaml if it exists, and otherwise keeps the defaults. Relative paths in the file are
// relative to the file's folder. The file is never written.
func load_config(path string) (*config, error) {
	c := default_config()

	explicit := path != ""
	if !explicit {
		path = config_file
	}

	content, err := os.ReadFile(path)
	if err != nil {
		if !explicit && errors.Is(err, os.ErrNotExist) {
			return c, nil
		}
		return nil, fmt.Errorf("unable to read the configuration %s: %w", path, err)
	}

	values, err := parse_yaml(string(content))
	if err != nil {
		return nil, fmt.Errorf("malformed configuration %s: %w", path, err)
	}

	c.Source = path
	folder := filepath.Dir(path)

	for key, v := range values {
		switch key {
		case "verbose":
			if c.Verbose, err = strconv.ParseBool(v.scalar); err != nil {
				return nil, fmt.Errorf("malformed configuration %s: verbose must be true or false", path)
			}
		case "id_directory":
			c.Id_directory = relative_to(folder, v.scalar)
		case "device_name":
			c.Device_name = v.scalar
		case "identity_broker":
			c.Broker = v.scalar
		case "trust_store", "turst_store":
			for _, f := range v.list {
				c.Trust_store = append(c.Trust_store, relative_to(folder, f))
			}
		default:
			fmt.Fprintf(os.Stderr, "warning: unknown key %q in %s, ignored\n", key, path)
		}
	}

	return c, nil
}

// relative_to resolves a relative path against folder; absolute and empty paths are kept.
func relative_to(folder string, path string) string {
	if path == "" || filepath.IsAbs(path) {
		return path
	}
	return filepath.Join(folder, path)
}

// existing_trust_store returns the trust store files that exist. Missing ones are skipped
// with a warning: the default configuration lists the trust chain, which only exists once
// get-trust-chain has run.
func (c *config) existing_trust_store() []string {
	var files []string
	for _, f := range c.Trust_store {
		if _, err := os.Stat(f); err != nil {
			if c.Verbose {
				fmt.Fprintf(os.Stderr, "trust store %s not found, skipped\n", f)
			}
			continue
		}
		files = append(files, f)
	}
	return files
}

// ------------------------------------------------------------------ the YAML subset

// yaml_value is a scalar or a list.
type yaml_value struct {
	scalar string
	list   []string
}

// parse_yaml reads the subset of YAML the configuration uses: "key: value" lines at the top
// level, values plain or quoted, lists either as "- item" lines under the key or as
// "[a, b]", and # comments. Anything else is an error naming the line.
func parse_yaml(content string) (map[string]yaml_value, error) {
	values := map[string]yaml_value{}
	current := "" // the key whose "- item" lines are being read

	for number, line := range strings.Split(content, "\n") {
		line = strip_comment(strings.TrimRight(line, "\r"))
		if strings.TrimSpace(line) == "" {
			continue
		}

		trimmed := strings.TrimSpace(line)

		if strings.HasPrefix(trimmed, "- ") || trimmed == "-" {
			if current == "" {
				return nil, fmt.Errorf("line %d: list item without a key", number+1)
			}
			item, err := unquote(strings.TrimSpace(strings.TrimPrefix(trimmed, "-")))
			if err != nil {
				return nil, fmt.Errorf("line %d: %w", number+1, err)
			}
			v := values[current]
			v.list = append(v.list, item)
			values[current] = v
			continue
		}

		if line[0] == ' ' || line[0] == '\t' {
			return nil, fmt.Errorf("line %d: unexpected indentation", number+1)
		}

		key, raw, found := strings.Cut(line, ":")
		key = strings.TrimSpace(key)
		if !found || key == "" {
			return nil, fmt.Errorf("line %d: expected \"key: value\"", number+1)
		}
		raw = strings.TrimSpace(raw)

		switch {
		case raw == "":
			values[key] = yaml_value{} // a list may follow
			current = key
		case strings.HasPrefix(raw, "["):
			if !strings.HasSuffix(raw, "]") {
				return nil, fmt.Errorf("line %d: unterminated list", number+1)
			}
			var list []string
			for _, item := range strings.Split(raw[1:len(raw)-1], ",") {
				if item = strings.TrimSpace(item); item == "" {
					continue
				}
				unquoted, err := unquote(item)
				if err != nil {
					return nil, fmt.Errorf("line %d: %w", number+1, err)
				}
				list = append(list, unquoted)
			}
			values[key] = yaml_value{list: list}
			current = ""
		default:
			scalar, err := unquote(raw)
			if err != nil {
				return nil, fmt.Errorf("line %d: %w", number+1, err)
			}
			values[key] = yaml_value{scalar: scalar, list: []string{scalar}}
			current = ""
		}
	}

	return values, nil
}

// strip_comment removes a # comment that is not inside quotes.
func strip_comment(line string) string {
	quote := byte(0)
	for i := 0; i < len(line); i++ {
		switch c := line[i]; {
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '"' || c == '\'':
			quote = c
		case c == '#' && (i == 0 || line[i-1] == ' ' || line[i-1] == '\t'):
			return line[:i]
		}
	}
	return line
}

// unquote removes matching single or double quotes.
func unquote(value string) (string, error) {
	if len(value) >= 2 && (value[0] == '"' || value[0] == '\'') {
		if value[len(value)-1] != value[0] {
			return "", fmt.Errorf("unterminated quote in %s", value)
		}
		if value[0] == '"' {
			return strconv.Unquote(value)
		}
		return strings.ReplaceAll(value[1:len(value)-1], "''", "'"), nil
	}
	if value == `"` || value == `'` {
		return "", errors.New("unterminated quote")
	}
	return value, nil
}
