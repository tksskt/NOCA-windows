// SPDX-FileCopyrightText: Copyright (c) 2026 The NOCA Windows port contributors
// SPDX-License-Identifier: Apache-2.0

package winproc

import (
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"unsafe"

	"golang.org/x/sys/windows"
)

var procGetExtendedTCPTable = windows.NewLazySystemDLL("iphlpapi.dll").NewProc("GetExtendedTcpTable")

// ListenerPIDs returns the owners of a listening TCP port, IPv4 and IPv6.
func ListenerPIDs(port uint16) ([]int, error) {
	// Row sizes and offsets of MIB_TCPROW_OWNER_PID and MIB_TCP6ROW_OWNER_PID.
	pids, err := tablePIDs(windows.AF_INET, 24, 8, 20, port)
	if err != nil {
		return nil, err
	}
	pids6, err := tablePIDs(windows.AF_INET6, 56, 20, 52, port)
	if err != nil {
		return nil, err
	}
	pids = append(pids, pids6...)
	slices.Sort(pids)
	return slices.Compact(pids), nil
}

func tablePIDs(family, rowSize, portOffset, pidOffset uint32, port uint16) ([]int, error) {
	const ownerPIDListener = 3 // TCP_TABLE_OWNER_PID_LISTENER
	size := uint32(16 * 1024)
	for range 5 { // The table can grow between two calls.
		buffer := make([]byte, size)
		code, _, _ := procGetExtendedTCPTable.Call(uintptr(unsafe.Pointer(&buffer[0])), uintptr(unsafe.Pointer(&size)),
			0, uintptr(family), ownerPIDListener, 0)
		if windows.Errno(code) == windows.ERROR_INSUFFICIENT_BUFFER {
			continue
		}
		if code != 0 {
			return nil, fmt.Errorf("read TCP listener table: %w", windows.Errno(code))
		}
		count := binary.LittleEndian.Uint32(buffer)
		if uint64(4)+uint64(count)*uint64(rowSize) > uint64(len(buffer)) {
			return nil, errors.New("read TCP listener table: truncated result")
		}
		pids := []int{}
		for i := range count {
			row := buffer[4+i*rowSize:]
			// The port is stored in network byte order in the first two bytes.
			if binary.BigEndian.Uint16(row[portOffset:]) == port {
				pids = append(pids, int(binary.LittleEndian.Uint32(row[pidOffset:])))
			}
		}
		return pids, nil
	}
	return nil, errors.New("read TCP listener table: size kept changing")
}
