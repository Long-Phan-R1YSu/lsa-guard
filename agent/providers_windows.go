package main

import (
	"fmt"
	"runtime"
	"slices"
	"sync"
	"time"

	"github.com/go-ole/go-ole"
	"github.com/go-ole/go-ole/oleutil"
)

type providerResults struct {
	configured, running check
	signing             map[string]check
}

var providerLock sync.Mutex

func readProviders() providerResults {
	// A stalled local WMI provider must not stall reporting or pile up workers.
	unavailable := check{"unknown", "Win32_DeviceGuard query timed out"}
	if providerLock.TryLock() {
		done := make(chan providerResults, 1)
		go func() {
			defer providerLock.Unlock()
			done <- queryProviders()
		}()
		select {
		case result := <-done:
			return result
		case <-time.After(8 * time.Second):
		}
	}
	return providerResults{configured: unavailable, running: unavailable}
}

func queryProviders() providerResults {
	unknown := check{"unknown", "Local Win32_DeviceGuard provider unavailable or access denied"}
	result := providerResults{configured: unknown, running: unknown, signing: make(map[string]check)}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := ole.CoInitializeEx(0, ole.COINIT_MULTITHREADED); err != nil {
		if code, ok := err.(*ole.OleError); !ok || code.Code() != 1 { // S_FALSE is also success
			return result
		}
	}
	defer ole.CoUninitialize()
	object, err := oleutil.CreateObject("WbemScripting.SWbemLocator")
	if err != nil {
		return result
	}
	defer object.Release()
	locator, err := object.QueryInterface(ole.IID_IDispatch)
	if err != nil {
		return result
	}
	defer locator.Release()
	guard, err := oleutil.CallMethod(locator, "ConnectServer", ".", `root\Microsoft\Windows\DeviceGuard`)
	if err == nil {
		defer guard.Clear()
		deviceGuard(guard.ToIDispatch(), &result)
	}
	smb, err := oleutil.CallMethod(locator, "ConnectServer", ".", `root\Microsoft\Windows\SMB`)
	if err == nil {
		defer smb.Clear()
		result.signing["LanmanWorkstation"] = smbSigning(smb.ToIDispatch(), "MSFT_SmbClientConfiguration")
		result.signing["LanmanServer"] = smbSigning(smb.ToIDispatch(), "MSFT_SmbServerConfiguration")
	}
	return result
}

func deviceGuard(service *ole.IDispatch, result *providerResults) {
	if service == nil {
		return
	}
	rows, err := oleutil.CallMethod(service, "ExecQuery",
		"SELECT SecurityServicesConfigured, SecurityServicesRunning FROM Win32_DeviceGuard")
	if err != nil {
		return
	}
	defer rows.Clear()
	if rows.ToIDispatch() == nil {
		return
	}
	row, err := oleutil.CallMethod(rows.ToIDispatch(), "ItemIndex", 0)
	if err != nil {
		return
	}
	defer row.Clear()
	if device := row.ToIDispatch(); device != nil {
		result.configured = guardFlag(device, "SecurityServicesConfigured", "configured")
		result.running = guardFlag(device, "SecurityServicesRunning", "active")
	}
}

func guardFlag(device *ole.IDispatch, property, present string) check {
	unknown := check{"unknown", "Win32_DeviceGuard." + property + " unavailable"}
	value, err := oleutil.GetProperty(device, property)
	if err != nil {
		return unknown
	}
	defer value.Clear()
	if value.VT&ole.VT_ARRAY == 0 || value.Val == 0 {
		return unknown
	}
	array := value.ToArray()
	if count, err := array.TotalElements(1); err != nil || count < 0 || count > 64 {
		return unknown
	}
	var flags []uint32
	for _, raw := range array.ToValueArray() {
		switch v := raw.(type) {
		case int32:
			flags = append(flags, uint32(v))
		case uint32:
			flags = append(flags, v)
		default:
			return unknown
		}
	}
	state := "disabled"
	if slices.Contains(flags, 1) {
		state = present
	}
	return check{state, fmt.Sprintf("Win32_DeviceGuard.%s = %v (Credential Guard = 1)", property, flags)}
}

func smbSigning(service *ole.IDispatch, class string) check {
	if service == nil {
		return check{}
	}
	result, err := oleutil.CallMethod(service, "ExecMethod", class, "GetConfiguration")
	if err != nil {
		return check{}
	}
	defer result.Clear()
	if result.ToIDispatch() == nil {
		return check{}
	}
	output, err := oleutil.GetProperty(result.ToIDispatch(), "Output")
	if err != nil {
		return check{}
	}
	defer output.Clear()
	if output.ToIDispatch() == nil {
		return check{}
	}
	value, err := oleutil.GetProperty(output.ToIDispatch(), "RequireSecuritySignature")
	if err != nil {
		return check{}
	}
	defer value.Clear()
	required, ok := value.Value().(bool)
	if !ok {
		return check{}
	}
	state := "disabled"
	if required {
		state = "configured"
	}
	return check{state, fmt.Sprintf("%s.RequireSecuritySignature = %t", class, required)}
}
