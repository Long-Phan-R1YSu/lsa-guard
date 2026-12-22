package main

import (
	"errors"
	"fmt"
	"log"
	"runtime"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const sysmonChannel = "Microsoft-Windows-Sysmon/Operational"

type check struct {
	State    string `json:"state"`
	Evidence string `json:"evidence"`
}

type assessment struct {
	Hostname   string           `json:"hostname"`
	AssessedAt time.Time        `json:"assessed_at"`
	Checks     map[string]check `json:"checks"`
}

func sendAssessments(server, token, hostname string) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		results := assess()
		snapshot := assessment{hostname, time.Now().UTC(), results}
		if err := post(server+"/assessments", token, snapshot); err != nil {
			log.Printf("assessment upload failed (%v), retrying with the next snapshot", err)
		}
		<-ticker.C
	}
}

func assess() map[string]check {
	result := map[string]check{
		"lsa_configuration": lsaConfiguration(),
		"lsa_protection":    wininitProtection(),
		"sysmon":            sysmonAvailability(),
	}
	provider := readProviders()
	result["credential_guard_configuration"] = provider.configured
	result["credential_guard"] = provider.running
	for key, service := range map[string]string{"smb_client_signing": "LanmanWorkstation", "smb_server_signing": "LanmanServer"} {
		signing := provider.signing[service]
		if signing.State == "" {
			const name = "RequireSecuritySignature"
			value, err := readDWORD(`SYSTEM\CurrentControlSet\Services\`+service+`\Parameters`, name)
			switch {
			case err != nil:
				signing = check{"unknown", service + " signing provider and registry value unavailable"}
			case value == 1:
				signing = check{"configured", service + " " + name + " = 1"}
			case value == 0:
				signing = check{"disabled", service + " " + name + " = 0"}
			default:
				signing = check{"unknown", fmt.Sprintf("%s %s = %d", service, name, value)}
			}
		}
		result[key] = signing
	}
	return result
}

func readDWORD(path, name string) (uint64, error) {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, path, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return 0, err
	}
	defer key.Close()
	value, kind, err := key.GetIntegerValue(name)
	if err == nil && kind != registry.DWORD {
		return 0, registry.ErrUnexpectedType
	}
	return value, err
}

func lsaConfiguration() check {
	const path = `SYSTEM\CurrentControlSet\Control\Lsa`
	value, err := readDWORD(path, "RunAsPPL")
	if errors.Is(err, registry.ErrNotExist) {
		return check{"unknown", "RunAsPPL is absent. Windows defaults or policy may apply."}
	}
	if err != nil {
		return check{"unknown", "RunAsPPL could not be read as a DWORD"}
	}
	evidence := fmt.Sprintf(`HKLM\%s\RunAsPPL = %d`, path, value)
	switch value {
	case 0:
		return check{"disabled", evidence}
	case 1, 2:
		return check{"configured", evidence}
	default:
		return check{"unknown", evidence}
	}
}

func wininitProtection() check {
	// EvtQuery and subsequent use of its handle must stay on one OS thread.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	uptime := windows.DurationSinceBoot()
	boot := time.Now().Add(-uptime)
	channel, _ := windows.UTF16PtrFromString("System")
	query, _ := windows.UTF16PtrFromString(wininitQuery(uptime))
	const channelReverse = 0x1 | 0x200
	handle, _, err := evtQuery.Call(0, uintptr(unsafe.Pointer(channel)), uintptr(unsafe.Pointer(query)), channelReverse)
	if handle == 0 {
		return check{"unknown", fmt.Sprintf("System log query failed (%v)", err)}
	}
	defer evtClose.Call(handle)
	var record uintptr
	var count uint32
	ok, _, err := evtNext.Call(handle, 1, uintptr(unsafe.Pointer(&record)), 2000, 0, uintptr(unsafe.Pointer(&count)))
	if ok == 0 || count == 0 {
		if err == windows.ERROR_NO_MORE_ITEMS {
			return check{"unknown", "No WinInit 12 record found for this boot"}
		}
		return check{"unknown", "Cannot read the current boot's WinInit 12 record"}
	}
	defer evtClose.Call(record)
	ev, err := render(record, make([]uint16, 8192))
	if err != nil || ev.Timestamp.Before(boot) || ev.Timestamp.After(time.Now()) ||
		ev.Channel != "System" || ev.Provider != "Microsoft-Windows-Wininit" || ev.EventID != 12 {
		return check{"unknown", "Unable to validate WinInit 12 for this boot"}
	}
	evidence := fmt.Sprintf("WinInit 12, record %d at %s, Level = %s", ev.RecordID, ev.Timestamp.Format(time.RFC3339), ev.Fields["Level"])
	if ev.Fields["Level"] == "4" {
		return check{"active", evidence}
	}
	return check{"unknown", evidence}
}

func sysmonAvailability() check {
	manager, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return check{"unknown", "Cannot query the local Service Control Manager"}
	}
	defer windows.CloseServiceHandle(manager)
	for _, name := range []string{"Sysmon64", "Sysmon", "Sysmon64a"} {
		ptr, _ := windows.UTF16PtrFromString(name)
		handle, err := windows.OpenService(manager, ptr, windows.SERVICE_QUERY_STATUS)
		if err == windows.ERROR_SERVICE_DOES_NOT_EXIST {
			continue
		}
		if err != nil {
			return check{"unknown", "Cannot open " + name + " for status queries"}
		}
		defer windows.CloseServiceHandle(handle)
		var status windows.SERVICE_STATUS
		if windows.QueryServiceStatus(handle, &status) != nil {
			return check{"unknown", "Cannot read " + name + " service status"}
		}
		switch status.CurrentState {
		case windows.SERVICE_RUNNING:
			return sysmonChannelState(name)
		case windows.SERVICE_STOPPED:
			return check{"disabled", name + " service is stopped"}
		default:
			return check{"unknown", name + " service is paused or changing state"}
		}
	}
	return sysmonChannelState("")
}

func sysmonChannelState(service string) check {
	path, _ := windows.UTF16PtrFromString(sysmonChannel)
	handle, _, err := wevtapi.NewProc("EvtOpenChannelConfig").Call(0, uintptr(unsafe.Pointer(path)), 0)
	if handle == 0 {
		if err == windows.ERROR_EVT_CHANNEL_NOT_FOUND {
			return check{"disabled", "Sysmon Operational channel is not installed"}
		}
		return check{"unknown", "Cannot read the Sysmon Operational channel configuration"}
	}
	defer evtClose.Call(handle)
	if service == "" {
		return check{"unknown", "Sysmon channel exists but no standard Sysmon service was found"}
	}
	// EvtChannelConfigEnabled (0) returns a Boolean EVT_VARIANT.
	var value struct {
		Bool, Padding, Count, Type uint32
	}
	var used uint32
	ok, _, _ := wevtapi.NewProc("EvtGetChannelConfigProperty").Call(handle, 0, 0, unsafe.Sizeof(value),
		uintptr(unsafe.Pointer(&value)), uintptr(unsafe.Pointer(&used)))
	if ok == 0 || value.Type != 13 {
		return check{"unknown", service + " running, channel status unavailable"}
	}
	if value.Bool == 0 {
		return check{"disabled", service + " running, Operational channel disabled"}
	}
	return check{"active", service + " running, Operational channel enabled"}
}
