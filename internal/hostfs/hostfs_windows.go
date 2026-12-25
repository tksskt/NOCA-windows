// SPDX-FileCopyrightText: Copyright (c) 2026 The NOCA Windows port contributors
// SPDX-License-Identifier: Apache-2.0

package hostfs

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
)

// ErrLink reports a symbolic link or junction where a real object is required.
var ErrLink = errors.New("path is a link or reparse point")

// Secure gives the current user sole access to an existing path and stops
// inheritance from the parent. Windows has no mode bits, so any mode that
// denies group and other access maps to the same list. Modes that share access,
// such as 0755 on an extracted program, keep the inherited list.
func Secure(path string, mode fs.FileMode) error {
	if mode.Perm()&0o077 != 0 {
		return nil
	}
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if isLink(path) {
		return &fs.PathError{Op: "secure", Path: path, Err: ErrLink}
	}
	user, err := currentUser()
	if err != nil {
		return err
	}
	// Setting an inheritable list walks the whole tree, so skip it when the
	// list is already the expected one.
	if exclusive(path, user, info.IsDir()) {
		return nil
	}
	inherit := ""
	if info.IsDir() {
		inherit = "OICI"
	}
	return setAccessList(path, "D:P(A;"+inherit+";FA;;;"+user.String()+")")
}

// allAppPackages stands for every program that runs in an app container.
const allAppPackages = "S-1-15-2-1"

// SecureForSandboxes is Secure for a folder of programs that sandboxes run. App
// containers of this user may read it as well, but not write to it.
func SecureForSandboxes(path string) error {
	user, err := currentUser()
	if err != nil {
		return err
	}
	if isLink(path) {
		return &fs.PathError{Op: "secure", Path: path, Err: ErrLink}
	}
	// Setting the list again would visit thousands of files.
	if entries, protected, err := accessList(path); err == nil && protected && len(entries) == 2 {
		first, second := (*windows.SID)(unsafe.Pointer(&entries[0].SidStart)), (*windows.SID)(unsafe.Pointer(&entries[1].SidStart))
		if first.Equals(user) && second.String() == allAppPackages {
			return nil
		}
	}
	return setAccessList(path, "D:P(A;OICI;FA;;;"+user.String()+")(A;OICI;0x1200a9;;;"+allAppPackages+")")
}

// setAccessList replaces the access list and stops inheritance from the parent.
func setAccessList(path, sddl string) error {
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return fmt.Errorf("build access list: %w", err)
	}
	acl, _, err := sd.DACL()
	if err != nil {
		return fmt.Errorf("build access list: %w", err)
	}
	err = windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl, nil)
	if err != nil {
		return &fs.PathError{Op: "secure", Path: path, Err: err}
	}
	return nil
}

// SecureFile is Secure for a file that this process has open. The handle from
// os.CreateTemp lacks the right to change the list, so the path is used.
func SecureFile(f *os.File, mode fs.FileMode) error { return Secure(f.Name(), mode) }

// Private reports whether nobody but the current user, the operating system and
// administrators can reach path. Administrators can take ownership of any file,
// so their entry, which every user profile has, does not widen access.
func Private(path string, _ fs.FileInfo) bool {
	if isLink(path) {
		return false
	}
	user, err := currentUser()
	if err != nil {
		return false
	}
	entries, _, err := accessList(path)
	if err != nil {
		return false
	}
	for _, entry := range entries {
		if entry.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 {
			continue
		}
		switch entry.Header.AceType {
		case windows.ACCESS_DENIED_ACE_TYPE:
			continue
		case windows.ACCESS_ALLOWED_ACE_TYPE:
			sid := (*windows.SID)(unsafe.Pointer(&entry.SidStart))
			if !sid.Equals(user) && !sid.IsWellKnown(windows.WinLocalSystemSid) && !sid.IsWellKnown(windows.WinBuiltinAdministratorsSid) {
				return false
			}
		default: // An entry type this code cannot read may grant access.
			return false
		}
	}
	return true
}

// Executable reports whether a regular file can be started. Windows decides by
// name and content at launch, not by permission bits.
func Executable(info fs.FileInfo) bool { return info.Mode().IsRegular() }

// SyncDir only checks that path is a directory: Windows cannot flush one through
// an ordinary handle, and NTFS journals the metadata itself.
func SyncDir(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return &fs.PathError{Op: "sync", Path: path, Err: windows.ERROR_DIRECTORY}
	}
	return nil
}

func isLink(path string) bool {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return true
	}
	attributes, err := windows.GetFileAttributes(name)
	if err != nil {
		return true
	}
	if attributes&windows.FILE_ATTRIBUTE_REPARSE_POINT == 0 {
		return false
	}
	// Cloud-synchronised folders also use reparse points; only links redirect.
	info, err := os.Lstat(path)
	return err != nil || info.Mode()&(fs.ModeSymlink|fs.ModeIrregular) != 0
}

func currentUser() (*windows.SID, error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, fmt.Errorf("read current user: %w", err)
	}
	return user.User.Sid, nil
}

// exclusive reports whether path already has the list that Secure would set.
func exclusive(path string, user *windows.SID, directory bool) bool {
	entries, protected, err := accessList(path)
	if err != nil || !protected || len(entries) != 1 {
		return false
	}
	entry := entries[0]
	want := uint8(0)
	if directory {
		want = windows.OBJECT_INHERIT_ACE | windows.CONTAINER_INHERIT_ACE
	}
	const fullAccess = windows.STANDARD_RIGHTS_REQUIRED | windows.SYNCHRONIZE | 0x1ff
	return entry.Header.AceType == windows.ACCESS_ALLOWED_ACE_TYPE && entry.Header.AceFlags == want &&
		entry.Mask == fullAccess && (*windows.SID)(unsafe.Pointer(&entry.SidStart)).Equals(user)
}

// accessList returns the entries of the access list and whether it ignores the
// parent's list. A missing list grants everyone full access, so it is an error.
func accessList(path string) ([]*windows.ACCESS_ALLOWED_ACE, bool, error) {
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return nil, false, err
	}
	control, _, err := sd.Control()
	if err != nil {
		return nil, false, err
	}
	acl, _, err := sd.DACL()
	if err != nil {
		return nil, false, err
	}
	if acl == nil {
		return nil, false, errors.New("path has no access list")
	}
	entries := make([]*windows.ACCESS_ALLOWED_ACE, 0, acl.AceCount)
	for i := range uint32(acl.AceCount) {
		var entry *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(acl, i, &entry); err != nil {
			return nil, false, err
		}
		entries = append(entries, entry)
	}
	return entries, control&windows.SE_DACL_PROTECTED != 0, nil
}

// MkdirAll creates path and any missing parents for the current user only.
// Existing directories are left as they are.
func MkdirAll(path string) error {
	top := ""
	for dir := filepath.Clean(path); ; dir = filepath.Dir(dir) {
		if _, err := os.Stat(dir); err == nil || !errors.Is(err, fs.ErrNotExist) {
			break
		}
		top = dir
		if filepath.Dir(dir) == dir {
			break
		}
	}
	if top != "" {
		// Everything created below the first new directory inherits its list. Another
		// process may create it first; it is then left as that process made it.
		if err := os.Mkdir(top, 0o700); err == nil {
			if err := Secure(top, 0o700); err != nil {
				return err
			}
		} else if !errors.Is(err, fs.ErrExist) {
			return err
		}
	}
	return os.MkdirAll(path, 0o700)
}
