/*
 * Copyright (c) 2026 Identity Plus, Inc.
 * SPDX-License-Identifier: BSD-3-Clause-Clear
 *
 * Part of the Identity Plus selfauthority client library for Go. Use of this source code is
 * governed by the Clear BSD License, found in the LICENSE file at the root of this repository.
 * The license grants no patent rights.
 */

package selfauthority

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Trust_chain_file is the file name of the trust chain in the service-id folder, as the CLI
// names it.
const Trust_chain_file = "identity-plus-root-ca.cer"

// compile-time checks: the filesystem wallets satisfy the interfaces
var (
	_ MTLS_ID_Wallet         = (*Filesystem_ID_Wallet)(nil)
	_ MTLS_Service_ID_Wallet = (*Filesystem_Service_ID_Wallet)(nil)
)

// ------------------------------------------------------------------ agent wallet

// Filesystem_ID_Wallet is the default MTLS_ID_Wallet: it keeps an agent ID on disk, in the
// same layout as the selfauthority CLI and libj: <name>.p12, <name>.password, <name>.cer,
// <name>.key.
//
// Every file is written atomically (temporary file, fsync, rename). Key material is readable
// by the owner only (0600) on POSIX systems. Several agents may share a folder, as long as
// their names differ.
type Filesystem_ID_Wallet struct {
	folder string
	name   string
}

// New_Filesystem_ID_Wallet returns a wallet for the agent name, in folder. The folder is
// created when the first ID is saved.
func New_Filesystem_ID_Wallet(folder string, name string) (*Filesystem_ID_Wallet, error) {
	if folder == "" {
		return nil, errors.New("the wallet folder must be specified")
	}
	if err := check_file_name(name); err != nil {
		return nil, err
	}
	return &Filesystem_ID_Wallet{folder: folder, name: name}, nil
}

// Agent_wallet returns the wallet of an agent ID in id_directory, as the CLI stores it.
func Agent_wallet(id_directory string, agent_name string) (*Filesystem_ID_Wallet, error) {
	return New_Filesystem_ID_Wallet(id_directory, agent_name)
}

// Service_wallet returns the wallet of the service ID in id_directory/service-id, as the CLI
// stores it.
func Service_wallet(id_directory string) (*Filesystem_Service_ID_Wallet, error) {
	return New_Filesystem_Service_ID_Wallet(filepath.Join(id_directory, "service-id"))
}

// Managed_service_wallet returns the wallet of the ID of a service the agent manages (not its
// own): id_directory/<domain>/service-id, the service-id folder of the service's own identity
// directory (id_directory/<domain>), as the gateway lays it out. A service agent enrolled later
// in id_directory/<domain> finds the ID there and rotates it from then on.
func Managed_service_wallet(id_directory string, domain string) (*Filesystem_Service_ID_Wallet, error) {
	if err := check_file_name(domain); err != nil {
		return nil, fmt.Errorf("invalid service domain: %w", err)
	}
	return Service_wallet(filepath.Join(id_directory, domain))
}

// Name returns the agent name.
func (w *Filesystem_ID_Wallet) Name() string { return w.name }

// Folder returns the folder holding the ID files.
func (w *Filesystem_ID_Wallet) Folder() string { return w.folder }

// Load returns the stored ID, or nil if there is no <name>.p12.
func (w *Filesystem_ID_Wallet) Load() (*MTLS_ID, error) {
	return load_bundle(w.folder, w.name)
}

// Save writes the ID; the .p12 is written last, as Load looks for it first.
func (w *Filesystem_ID_Wallet) Save(id *MTLS_ID) error {
	return save_bundle(w.folder, w.name, id)
}

// ------------------------------------------------------------------ service wallet

// Filesystem_Service_ID_Wallet is the default MTLS_Service_ID_Wallet: it keeps the service ID
// and the trust chain on disk, in the CLI layout: service-id/<name>.p12|.password|.cer|.key
// and service-id/identity-plus-root-ca.cer.
//
// The service name is configured in Identity Plus and arrives with the issued ID, so it is not
// needed up front: Save uses the issued name, Load finds the stored one.
type Filesystem_Service_ID_Wallet struct {
	folder string

	mu   sync.Mutex // guards name, which comes from Identity Plus with the issued ID
	name string
}

// New_Filesystem_Service_ID_Wallet returns a wallet for the service ID kept in
// service_id_directory (the CLI's service-id folder), created when first written.
func New_Filesystem_Service_ID_Wallet(service_id_directory string) (*Filesystem_Service_ID_Wallet, error) {
	if service_id_directory == "" {
		return nil, errors.New("the service ID folder must be specified")
	}
	return &Filesystem_Service_ID_Wallet{folder: service_id_directory}, nil
}

// Name returns the service name as configured in Identity Plus; "" until an ID has been
// loaded or saved.
func (w *Filesystem_Service_ID_Wallet) Name() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.name
}

// Folder returns the service-id folder.
func (w *Filesystem_Service_ID_Wallet) Folder() string { return w.folder }

// Trust_chain_path returns the path of the trust chain file.
func (w *Filesystem_Service_ID_Wallet) Trust_chain_path() string {
	return filepath.Join(w.folder, Trust_chain_file)
}

// Load finds the newest <name>.p12 in the folder and loads it, taking its name. Newest,
// because a service renamed in Identity Plus leaves the previous files behind (the library
// never deletes). Returns nil if there is none.
func (w *Filesystem_Service_ID_Wallet) Load() (*MTLS_ID, error) {
	stored, err := newest_bundle_name(w.folder)
	if err != nil || stored == "" {
		return nil, err
	}

	id, err := load_bundle(w.folder, stored)
	if err != nil {
		return nil, err
	}

	w.mu.Lock()
	w.name = stored
	w.mu.Unlock()

	return id, nil
}

// Save writes the ID under the service name it carries; it fails if the ID has no name.
func (w *Filesystem_Service_ID_Wallet) Save(id *MTLS_ID) error {
	if id == nil || strings.TrimSpace(id.Name) == "" {
		return errors.New("the service ID arrived without a name")
	}
	if err := save_bundle(w.folder, id.Name, id); err != nil {
		return err
	}

	w.mu.Lock()
	w.name = id.Name
	w.mu.Unlock()

	return nil
}

// Load_trust_chain returns the stored trust chain, or "" if there is none.
func (w *Filesystem_Service_ID_Wallet) Load_trust_chain() (string, error) {
	content, err := read_optional(w.Trust_chain_path())
	return string(content), err
}

// Save_trust_chain writes the trust chain as identity-plus-root-ca.cer, readable by everyone
// (0644): it holds public certificates only.
func (w *Filesystem_Service_ID_Wallet) Save_trust_chain(pem string) error {
	if err := os.MkdirAll(w.folder, 0o755); err != nil {
		return err
	}
	return write_atomically(w.Trust_chain_path(), []byte(pem), 0o644)
}

// ------------------------------------------------------------------ shared file handling

// load_bundle reads an ID stored as <name>.p12|.password|.cer|.key; nil if there is no .p12.
func load_bundle(folder string, name string) (*MTLS_ID, error) {
	p12, err := read_optional(file_path(folder, name, ".p12"))
	if err != nil || p12 == nil {
		return nil, err
	}

	password, err := read_optional(file_path(folder, name, ".password"))
	if err != nil {
		return nil, err
	}
	certificate, err := read_optional(file_path(folder, name, ".cer"))
	if err != nil {
		return nil, err
	}
	private_key, err := read_optional(file_path(folder, name, ".key"))
	if err != nil {
		return nil, err
	}

	return &MTLS_ID{
		Name:        name,
		P12:         p12,
		Password:    strings.TrimSpace(string(password)),
		Certificate: certificate,
		Private_key: private_key,
	}, nil
}

// save_bundle writes an ID as <name>.p12|.password|.cer|.key, each file atomically.
// Refuses an ID that was not issued, so a "nothing to do" response can never replace a
// working ID with empty files. The .p12 goes last: load_bundle keys off it, so a reader
// never sees a new bundle with an old password.
func save_bundle(folder string, name string, id *MTLS_ID) error {
	if !id.Issued() {
		return errors.New("refusing to save an ID that was not issued")
	}
	if len(id.Certificate) == 0 || len(id.Private_key) == 0 {
		return errors.New("refusing to save an ID without its certificate and private key")
	}
	if err := check_file_name(name); err != nil {
		return err
	}
	if err := os.MkdirAll(folder, 0o755); err != nil { // the files inside carry their own permissions
		return err
	}

	files := []struct {
		extension string
		content   []byte
		mode      fs.FileMode
	}{
		{".password", []byte(id.Password), 0o600},
		{".key", id.Private_key, 0o600},
		{".cer", id.Certificate, 0o644},
		{".p12", id.P12, 0o600},
	}

	for _, f := range files {
		if err := write_atomically(file_path(folder, name, f.extension), f.content, f.mode); err != nil {
			return fmt.Errorf("unable to save the identity %s: %w", name, err)
		}
	}

	return nil
}

// write_atomically writes to a temporary file in the same folder, flushes it to disk, then
// renames it over the target, so readers see either the old or the new content, never a
// partial file, and the content survives a crash once this returns.
func write_atomically(target string, content []byte, mode fs.FileMode) (err error) {
	folder := filepath.Dir(target)

	tmp, err := os.CreateTemp(folder, "."+filepath.Base(target)+".*.tmp") // created 0600
	if err != nil {
		return err
	}

	// on any failure below, remove the temporary file; "err" is the named result
	defer func() {
		if err != nil {
			tmp.Close()
			os.Remove(tmp.Name())
		}
	}()

	if _, err = tmp.Write(content); err != nil {
		return err
	}
	if err = tmp.Sync(); err != nil {
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	if err = os.Chmod(tmp.Name(), mode); err != nil {
		return err
	}
	if err = os.Rename(tmp.Name(), target); err != nil {
		return err
	}

	sync_folder(folder) // makes the rename itself durable
	return nil
}

// sync_folder flushes a folder's entries to disk; best effort (not supported everywhere,
// for example on Windows).
func sync_folder(folder string) {
	if d, err := os.Open(folder); err == nil {
		d.Sync()
		d.Close()
	}
}

// read_optional returns the file's content, or nil and no error if it does not exist.
func read_optional(path string) ([]byte, error) {
	content, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	return content, err
}

// newest_bundle_name returns the name of the newest <name>.p12 in the folder; "" if there is
// none or the folder does not exist.
func newest_bundle_name(folder string) (string, error) {
	entries, err := os.ReadDir(folder)
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}

	newest, newest_time := "", time.Time{}
	for _, e := range entries {
		file_name := e.Name()
		if !e.Type().IsRegular() || !strings.HasSuffix(file_name, ".p12") || strings.HasPrefix(file_name, ".") {
			continue // skips folders, other files, and leftover temporary files
		}
		info, err := e.Info()
		if err != nil {
			continue // disappeared meanwhile
		}
		if newest == "" || info.ModTime().After(newest_time) {
			newest, newest_time = strings.TrimSuffix(file_name, ".p12"), info.ModTime()
		}
	}

	return newest, nil
}

// file_path returns the path of an ID file in the folder.
func file_path(folder string, name string, extension string) string {
	return filepath.Join(folder, name+extension)
}

// check_file_name rejects names that cannot be used as a file name in the wallet folder,
// such as names with path separators: names come from configuration or from Identity Plus,
// and must never point outside the folder.
func check_file_name(name string) error {
	if strings.TrimSpace(name) == "" {
		return errors.New("the ID name must be specified")
	}
	if name == "." || name == ".." || strings.HasPrefix(name, ".") || strings.ContainsAny(name, `/\`+"\x00") {
		return fmt.Errorf("invalid ID name for a file wallet: %q", name)
	}
	return nil
}
